// 只要payload进入innerHTML：source:location.hash-->sink:innerhtml
// 增强版：Hook更多Sink，并记录来源（简化）
(function(){
    // ---------------- Hook 属性sink ----------------
    const sinkProps = [
        "innerHTML", "outerHTML", "insertAdjacentHTML",
        "setAttribute", "textContent", "innerText"
    ];
    for(const prop of sinkProps){
        if(Element.prototype.hasOwnProperty(prop) || prop in Element.prototype){
            const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, prop);
            if(!descriptor && prop === "setAttribute"){
                // setAttribute特殊处理
                continue;
            }
            if(descriptor && descriptor.set){
                Object.defineProperty(Element.prototype, prop, {
                    set: function(value){
                        console.log("[XSS SINK]", prop, value);
                        return descriptor.set.call(this, value);
                    },
                    configurable: true
                });
            }
        }
    }

    // ---------------- Hook document.write ----------------
    const originalWrite = document.write;
    document.write = function(content){
        console.log("[XSS SINK]", "document.write", content);
        return originalWrite.call(document, content);
    };
    const originalWriteln = document.writeln;
    document.writeln = function(content){
        console.log("[XSS SINK]", "document.writeln", content);
        return originalWriteln.call(document, content);
    };

    // ---------------- Hook eval (危险sink) ----------------
    const originalEval = window.eval;
    window.eval = function(code){
        console.log("[XSS SINK]", "eval", code);
        return originalEval.call(this, code);
    };

    // ---------------- Hook setTimeout/setInterval 字符串形式 ----------------
    const originalSetTimeout = window.setTimeout;
    window.setTimeout = function(codeOrFunc, delay){
        if(typeof codeOrFunc === "string"){
            console.log("[XSS SINK]", "setTimeout(string)", codeOrFunc);
        }
        return originalSetTimeout.apply(this, arguments);
    };
    const originalSetInterval = window.setInterval;
    window.setInterval = function(codeOrFunc, delay){
        if(typeof codeOrFunc === "string"){
            console.log("[XSS SINK]", "setInterval(string)", codeOrFunc);
        }
        return originalSetInterval.apply(this, arguments);
    };

    // ---------------- 模拟Source记录（location.hash等变化）---------------
    let lastHash = location.hash;
    setInterval(() => {
        if(location.hash !== lastHash){
            console.log("[XSS SOURCE] location.hash changed to", location.hash);
            lastHash = location.hash;
        }
    }, 100);
})();