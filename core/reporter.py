"""Report generation for CSV, JSON, and HTML scan outputs."""

import csv
import html
import json
import os
import pathlib
import time
from urllib.parse import urlparse

from config import Config


RISK_LEVELS = {
    "反射型": "中危",
    "存储型": "高危",
    "DOM型": "中危",
}

FIX_SUGGESTIONS = {
    "反射型": "按输出上下文进行编码：HTML 文本用 HTML escape，属性值用属性编码，JavaScript 字符串用 JS 字符串编码。",
    "存储型": "存储前校验输入，输出时严格编码，并结合 CSP、HttpOnly Cookie 和富文本白名单策略。",
    "DOM型": "避免将不可信输入传入 innerHTML、document.write、eval、setTimeout(string) 等危险 sink。",
}

STATUS_LABELS = {
    "confirmed": "已确认执行",
    "reflected": "已确认反射",
    "suspected": "疑似",
}


def _normalize_result(row):
    """Accept legacy tuple results and structured dict results."""
    if isinstance(row, dict):
        item = dict(row)
        item.setdefault("id", "")
        item.setdefault("type", "未知")
        item.setdefault("parameter", "")
        item.setdefault("payload", "")
        item.setdefault("url", "")
        item.setdefault("context", "")
        item.setdefault("method", "GET")
        item.setdefault("status", "reflected")
        item.setdefault("confidence", "medium")
        item.setdefault("evidence", {})
        return item

    vuln_type, parameter, payload, url = row[:4]
    return {
        "id": "",
        "type": vuln_type,
        "parameter": parameter,
        "payload": payload,
        "url": url,
        "context": "",
        "method": "GET",
        "status": "reflected",
        "confidence": "medium",
        "evidence": {},
    }


def _base_type(vuln_type):
    return vuln_type.split("-")[0]


def _build_report_data(results, target_url, safety_summary=None):
    vulnerabilities = []

    for row in results:
        item = _normalize_result(row)
        base = _base_type(item["type"])
        item["risk_level"] = RISK_LEVELS.get(base, "低危")
        item["fix_suggestion"] = FIX_SUGGESTIONS.get(base, "对输入输出进行过滤和编码。")
        vulnerabilities.append(item)

    confirmed = sum(1 for item in vulnerabilities if item["status"] == "confirmed")
    reflected = sum(1 for item in vulnerabilities if item["status"] == "reflected")
    suspected = sum(1 for item in vulnerabilities if item["status"] == "suspected")

    return {
        "target": target_url,
        "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_vulns": len(vulnerabilities),
        "summary": {
            "confirmed": confirmed,
            "reflected": reflected,
            "suspected": suspected,
        },
        "safety": safety_summary or {},
        "vulnerabilities": vulnerabilities,
    }


def _write_csv(path, report_data):
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "ID",
                "类型",
                "状态",
                "置信度",
                "方法",
                "上下文",
                "注入位置",
                "Payload",
                "所在页面",
                "风险等级",
                "修复建议",
            ]
        )
        for item in report_data["vulnerabilities"]:
            writer.writerow(
                [
                    item["id"],
                    item["type"],
                    STATUS_LABELS.get(item["status"], item["status"]),
                    item["confidence"],
                    item["method"],
                    item["context"],
                    item["parameter"],
                    item["payload"],
                    item["url"],
                    item["risk_level"],
                    item["fix_suggestion"],
                ]
            )


def _write_json(path, report_data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)


def _relative_asset(path, report_path):
    if not path:
        return ""
    try:
        return pathlib.Path(path).resolve().relative_to(pathlib.Path(report_path).resolve().parent).as_posix()
    except ValueError:
        return pathlib.Path(path).resolve().as_posix()


def _write_sarif(path, report_data):
    results = []
    for item in report_data["vulnerabilities"]:
        level = "error" if item["status"] == "confirmed" else "warning"
        results.append(
            {
                "ruleId": item["type"],
                "level": level,
                "message": {
                    "text": f"{item['type']} in parameter '{item['parameter']}' ({item['status']}/{item['confidence']})"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": item["url"],
                            }
                        }
                    }
                ],
                "properties": {
                    "id": item["id"],
                    "payload": item["payload"],
                    "context": item["context"],
                    "method": item["method"],
                    "risk_level": item["risk_level"],
                    "evidence": item.get("evidence", {}),
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "xss_scanner",
                        "informationUri": "https://github.com/AukSoryu/xss_scanner",
                        "rules": [
                            {
                                "id": "反射型",
                                "name": "Reflected XSS",
                                "shortDescription": {"text": "Reflected cross-site scripting"},
                            },
                            {
                                "id": "DOM型",
                                "name": "DOM XSS",
                                "shortDescription": {"text": "DOM-based cross-site scripting"},
                            },
                            {
                                "id": "存储型",
                                "name": "Stored XSS",
                                "shortDescription": {"text": "Stored cross-site scripting"},
                            },
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(sarif, f, indent=2, ensure_ascii=False)


def _html_row(item, report_path):
    evidence = item.get("evidence", {})
    snippet = evidence.get("response_snippet") or ""
    browser_evidence = evidence.get("browser_evidence") or {}
    console_messages = browser_evidence.get("console_messages") or []
    screenshot = _relative_asset(browser_evidence.get("screenshot"), report_path)
    raw_json = json.dumps(item, ensure_ascii=False, indent=2)
    search_text = " ".join(
        [
            item["type"],
            item["status"],
            item["confidence"],
            item["parameter"],
            item["context"],
            item["url"],
            item["payload"],
        ]
    )
    screenshot_html = (
        f'<a class="screenshot" href="{html.escape(screenshot)}" target="_blank">'
        f'<img src="{html.escape(screenshot)}" alt="evidence screenshot"></a>'
        if screenshot
        else '<div class="empty-shot">无截图证据</div>'
    )

    return f"""
    <article class="finding finding-{html.escape(item['status'])}" data-status="{html.escape(item['status'])}" data-search="{html.escape(search_text.lower())}">
      <header>
        <div>
          <h2>{html.escape(item['type'])}</h2>
          <p>{html.escape(item['url'])}</p>
        </div>
        <span class="badge">{html.escape(STATUS_LABELS.get(item['status'], item['status']))}</span>
      </header>
      <dl>
        <div><dt>ID</dt><dd>{html.escape(item['id'])}</dd></div>
        <div><dt>参数</dt><dd>{html.escape(item['parameter'])}</dd></div>
        <div><dt>方法</dt><dd>{html.escape(item['method'])}</dd></div>
        <div><dt>上下文</dt><dd>{html.escape(item['context'])}</dd></div>
        <div><dt>置信度</dt><dd>{html.escape(item['confidence'])}</dd></div>
        <div><dt>风险</dt><dd>{html.escape(item['risk_level'])}</dd></div>
      </dl>
      <div class="actions">
        <button type="button" data-copy="{html.escape(item['payload'])}">复制 Payload</button>
        <button type="button" data-copy="{html.escape(item['url'])}">复制 URL</button>
      </div>
      <h3>Payload</h3>
      <pre>{html.escape(item['payload'])}</pre>
      <h3>截图证据</h3>
      {screenshot_html}
      <h3>证据片段</h3>
      <pre>{html.escape(snippet or '无响应片段')}</pre>
      <h3>浏览器证据</h3>
      <pre>{html.escape(json.dumps(console_messages, ensure_ascii=False, indent=2) if console_messages else '未执行浏览器验证或未触发')}</pre>
      <details>
        <summary>原始 JSON</summary>
        <pre>{html.escape(raw_json)}</pre>
      </details>
      <h3>修复建议</h3>
      <p>{html.escape(item['fix_suggestion'])}</p>
    </article>
    """


def _write_html(path, report_data):
    findings = "\n".join(_html_row(item, path) for item in report_data["vulnerabilities"])
    summary = report_data["summary"]
    safety = report_data.get("safety") or {}
    safety_policy = safety.get("policy") or {}
    skipped = safety.get("skipped") or {}
    safety_html = ""
    if safety:
        skipped_rows = "".join(
            f"<div><dt>{html.escape(reason)}</dt><dd>{count}</dd></div>"
            for reason, count in skipped.items()
        ) or "<div><dt>skipped</dt><dd>0</dd></div>"
        safety_html = f"""
        <section class="safety">
          <h2>生产安全策略</h2>
          <dl>
            <div><dt>生产模式</dt><dd>{html.escape(str(safety_policy.get('production_mode')))}</dd></div>
            <div><dt>只读模式</dt><dd>{html.escape(str(safety_policy.get('read_only')))}</dd></div>
            <div><dt>请求预算</dt><dd>{html.escape(str(safety_policy.get('request_budget')))}</dd></div>
            <div><dt>已用请求</dt><dd>{html.escape(str(safety.get('requests_used')))}</dd></div>
            <div><dt>允许 Host</dt><dd>{html.escape(', '.join(safety_policy.get('allowed_hosts') or []))}</dd></div>
            <div><dt>包含路径</dt><dd>{html.escape(', '.join(safety_policy.get('include_paths') or []))}</dd></div>
            <div><dt>排除路径</dt><dd>{html.escape(', '.join(safety_policy.get('exclude_paths') or []))}</dd></div>
            {skipped_rows}
          </dl>
        </section>
        """
    embedded_json = json.dumps(report_data, ensure_ascii=False).replace("</", "<\\/")
    document = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>XSS Scanner Report</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #f6f7f9;
      --panel: #ffffff;
      --text: #1f2933;
      --muted: #667085;
      --line: #d7dde5;
      --high: #b42318;
      --mid: #b54708;
      --ok: #027a48;
      --blue: #175cd3;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }}
    main {{ max-width: 1180px; margin: 0 auto; padding: 32px 20px; }}
    .top {{ display: flex; justify-content: space-between; gap: 20px; align-items: flex-start; }}
    h1 {{ margin: 0 0 8px; font-size: 28px; }}
    h2 {{ margin: 0; font-size: 18px; }}
    h3 {{ margin: 18px 0 8px; font-size: 13px; color: var(--muted); text-transform: uppercase; }}
    .target {{ color: var(--muted); word-break: break-all; }}
    .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 22px 0; align-items: center; }}
    .toolbar input {{ flex: 1 1 260px; border: 1px solid var(--line); border-radius: 6px; padding: 10px 12px; font: inherit; }}
    .toolbar button, .actions button {{
      border: 1px solid var(--line);
      background: var(--panel);
      color: var(--text);
      border-radius: 6px;
      padding: 9px 12px;
      cursor: pointer;
      font: inherit;
    }}
    .toolbar button.active {{ background: var(--text); color: #fff; border-color: var(--text); }}
    .stats {{ display: grid; grid-template-columns: repeat(4, minmax(110px, 1fr)); gap: 12px; margin: 24px 0; }}
    .stat {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }}
    .stat strong {{ display: block; font-size: 24px; }}
    .finding {{ background: var(--panel); border: 1px solid var(--line); border-left-width: 5px; border-radius: 8px; padding: 18px; margin: 14px 0; }}
    .safety {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 18px; margin: 18px 0; }}
    .finding-confirmed {{ border-left-color: var(--high); }}
    .finding-reflected {{ border-left-color: var(--mid); }}
    .finding-suspected {{ border-left-color: var(--muted); }}
    .finding header {{ display: flex; justify-content: space-between; gap: 16px; }}
    .finding header p {{ margin: 4px 0 0; color: var(--muted); word-break: break-all; }}
    .badge {{ align-self: flex-start; border: 1px solid var(--line); border-radius: 999px; padding: 4px 10px; white-space: nowrap; }}
    .actions {{ display: flex; gap: 8px; flex-wrap: wrap; margin: 12px 0; }}
    .screenshot {{ display: block; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; background: #fff; max-width: 760px; }}
    .screenshot img {{ display: block; width: 100%; height: auto; }}
    .empty-shot {{ border: 1px dashed var(--line); border-radius: 8px; padding: 18px; color: var(--muted); }}
    details {{ margin-top: 14px; }}
    summary {{ cursor: pointer; color: var(--blue); }}
    .hidden {{ display: none; }}
    dl {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin: 16px 0; }}
    dt {{ color: var(--muted); font-size: 12px; }}
    dd {{ margin: 2px 0 0; word-break: break-word; }}
    pre {{ white-space: pre-wrap; word-break: break-word; background: #111827; color: #f9fafb; border-radius: 6px; padding: 12px; overflow: auto; }}
    @media (max-width: 720px) {{
      .top {{ display: block; }}
      .stats {{ grid-template-columns: repeat(2, 1fr); }}
      .finding header {{ display: block; }}
      .badge {{ display: inline-block; margin-top: 10px; }}
    }}
  </style>
</head>
<body>
  <main>
    <section class="top">
      <div>
        <h1>XSS Scanner Report</h1>
        <div class="target">{html.escape(report_data['target'])}</div>
      </div>
      <div>{html.escape(report_data['scan_time'])}</div>
    </section>
    <section class="stats">
      <div class="stat"><strong>{report_data['total_vulns']}</strong><span>总发现</span></div>
      <div class="stat"><strong>{summary['confirmed']}</strong><span>已确认执行</span></div>
      <div class="stat"><strong>{summary['reflected']}</strong><span>已确认反射</span></div>
      <div class="stat"><strong>{summary['suspected']}</strong><span>疑似</span></div>
    </section>
    {safety_html}
    <section class="toolbar">
      <input id="search" type="search" placeholder="搜索参数、URL、payload、状态">
      <button type="button" class="active" data-filter="all">全部</button>
      <button type="button" data-filter="confirmed">已确认执行</button>
      <button type="button" data-filter="reflected">已确认反射</button>
      <button type="button" data-filter="suspected">疑似</button>
      <button type="button" id="exportJson">下载 JSON</button>
    </section>
    <section id="findings">
      {findings or '<p>没有发现漏洞。</p>'}
    </section>
  </main>
  <script type="application/json" id="reportData">{embedded_json}</script>
  <script>
    const search = document.getElementById('search');
    const findings = Array.from(document.querySelectorAll('.finding'));
    const filterButtons = Array.from(document.querySelectorAll('[data-filter]'));
    let activeFilter = 'all';

    function applyFilters() {{
      const q = (search.value || '').trim().toLowerCase();
      findings.forEach(item => {{
        const statusOk = activeFilter === 'all' || item.dataset.status === activeFilter;
        const searchOk = !q || item.dataset.search.includes(q);
        item.classList.toggle('hidden', !(statusOk && searchOk));
      }});
    }}

    search.addEventListener('input', applyFilters);
    filterButtons.forEach(button => {{
      button.addEventListener('click', () => {{
        activeFilter = button.dataset.filter;
        filterButtons.forEach(b => b.classList.toggle('active', b === button));
        applyFilters();
      }});
    }});

    document.querySelectorAll('[data-copy]').forEach(button => {{
      button.addEventListener('click', async () => {{
        await navigator.clipboard.writeText(button.dataset.copy);
        const old = button.textContent;
        button.textContent = '已复制';
        setTimeout(() => button.textContent = old, 900);
      }});
    }});

    document.getElementById('exportJson').addEventListener('click', () => {{
      const blob = new Blob([document.getElementById('reportData').textContent], {{ type: 'application/json' }});
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'xss-scanner-report.json';
      a.click();
      URL.revokeObjectURL(a.href);
    }});
  </script>
</body>
</html>
"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(document)


def generate_report(results, target_url, safety_summary=None):
    """Generate configured reports and return a dict of output paths."""
    os.makedirs(Config.RESULTS_DIR, exist_ok=True)

    hostname = urlparse(target_url).hostname or "unknown"
    timestamp = time.strftime("%y%m%d%H%M%S")
    base_filename = f"{hostname}_{timestamp}"
    formats = {fmt.strip().lower() for fmt in Config.OUTPUT_FORMAT.split(",") if fmt.strip()}

    report_data = _build_report_data(results, target_url, safety_summary=safety_summary)
    paths = {}

    if "csv" in formats:
        csv_path = os.path.join(Config.RESULTS_DIR, f"{base_filename}.csv")
        _write_csv(csv_path, report_data)
        paths["csv"] = csv_path
        print(f"[+] CSV报告: {csv_path}")

    if "json" in formats:
        json_path = os.path.join(Config.RESULTS_DIR, f"{base_filename}.json")
        _write_json(json_path, report_data)
        paths["json"] = json_path
        print(f"[+] JSON报告: {json_path}")

    if "html" in formats:
        html_path = os.path.join(Config.RESULTS_DIR, f"{base_filename}.html")
        _write_html(html_path, report_data)
        paths["html"] = html_path
        print(f"[+] HTML报告: {html_path}")

    if "sarif" in formats:
        sarif_path = os.path.join(Config.RESULTS_DIR, f"{base_filename}.sarif")
        _write_sarif(sarif_path, report_data)
        paths["sarif"] = sarif_path
        print(f"[+] SARIF报告: {sarif_path}")

    return paths
