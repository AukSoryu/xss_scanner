"""
报告生成：CSV + JSON，包含漏洞详情、风险等级、修复建议
"""
import csv
import json
import os
import time
from urllib.parse import urlparse
from config import Config

# 风险等级与修复建议映射（简单示例）
RISK_LEVELS = {
    "反射型": "中危",
    "存储型": "高危",
    "DOM型": "中危"
}
FIX_SUGGESTIONS = {
    "反射型": "对输入进行HTML实体编码，使用上下文敏感的转义函数。",
    "存储型": "对输出进行严格过滤，使用内容安全策略(CSP)，对用户输入进行白名单校验。",
    "DOM型": "避免使用 innerHTML、document.write 等危险sink，使用 textContent 或 safe DOM API。"
}

def generate_report(results, target_url):
    """生成 CSV 和 JSON 报告"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    results_dir = os.path.join(os.path.dirname(script_dir), "results")
    os.makedirs(results_dir, exist_ok=True)

    hostname = urlparse(target_url).hostname or "unknown"
    timestamp = time.strftime("%y%m%d%H%M")
    base_filename = f"{hostname}_{timestamp}"
    csv_path = os.path.join(results_dir, f"{base_filename}.csv")
    json_path = os.path.join(results_dir, f"{base_filename}.json")

    # 准备详细数据
    report_data = {
        "target": target_url,
        "scan_time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_vulns": len(results),
        "vulnerabilities": []
    }

    # 写入 CSV（保持列简洁）
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["类型", "注入位置", "Payload", "所在页面", "风险等级", "修复建议"])
        for row in results:
            # row 格式: (类型, 参数, payload, url)
            vuln_type = row[0]
            risk = RISK_LEVELS.get(vuln_type.split('-')[0], "低危")
            fix = FIX_SUGGESTIONS.get(vuln_type.split('-')[0], "对输入输出进行过滤编码。")
            writer.writerow([vuln_type, row[1], row[2], row[3], risk, fix])

            # 同时填充 JSON 详情
            report_data["vulnerabilities"].append({
                "type": vuln_type,
                "parameter": row[1],
                "payload": row[2],
                "url": row[3],
                "risk_level": risk,
                "fix_suggestion": fix,
                "request_sample": None,   # 可扩展为存储请求头/体
                "response_sample": None
            })

    # 写入 JSON
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2, ensure_ascii=False)

    print(f"[+] CSV报告: {csv_path}")
    print(f"[+] JSON报告: {json_path}")