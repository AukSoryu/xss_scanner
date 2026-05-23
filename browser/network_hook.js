(function(){

    // ---------------- fetch hook ----------------
    const originalFetch = window.fetch;

    window.fetch = async function(...args){

        console.log(
            "[FETCH]",
            JSON.stringify(args)
        );

        return originalFetch.apply(
            this,
            args
        );
    };

    // ---------------- XHR hook ----------------
    const originalOpen = XMLHttpRequest.prototype.open;

    XMLHttpRequest.prototype.open = function(

        method,
        url,
        ...rest
    ){

        console.log(
            "[XHR]",
            method,
            url
        );

        return originalOpen.call(
            this,
            method,
            url,
            ...rest
        );
    };

})();