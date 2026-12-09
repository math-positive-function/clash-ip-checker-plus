// Clash IP Checker 离线检测结果扩展。
// 将本文件追加到现有扩展脚本末尾，或替换该订阅默认的空扩展脚本。
// 不联网、不读取文件，不需要检测程序后台运行；标签为历史检测结果。
// 保留原节点，按导出阈值增加低风险和日常使用两个组。
var main;
(function () {
    var previousMain = typeof main === "function" ? main : null;
    var records = __IPQ_RECORDS__;
    var mode = __IPQ_MODE__;
    var threshold = __IPQ_THRESHOLD__;
    var groups = __IPQ_GROUPS__;
    var skip = ["剩余", "重置", "到期", "有效期", "官网", "网址", "更新", "公告", "续费", "套餐"];
    var suffix = / 〖IPQ:[^〗]*〗$/;
    function stable(v) {
        if (v === null || typeof v !== "object") return JSON.stringify(v);
        if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
        return "{" + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ":" + stable(v[k]); }).join(",") + "}";
    }
    function fingerprint(p) {
        var body = {};
        Object.keys(p).forEach(function (k) { if (k !== "name") body[k] = p[k]; });
        var s = stable(body), a = 2166136261, b = 2246822507;
        for (var i = 0; i < s.length; i++) {
            a = Math.imul(a ^ s.charCodeAt(i), 16777619) >>> 0;
            b = Math.imul(b ^ s.charCodeAt(i), 16777619) >>> 0;
        }
        function hex(n) { return ("00000000" + n.toString(16)).slice(-8); }
        return hex(a) + hex(b);
    }
    function valid(r) {
        return r && !r.error && typeof r.score === "number" && isFinite(r.score) && r.score >= 0 && r.score <= 100;
    }
    function category(r) { return valid(r) && r.score < threshold ? "clean" : "daily"; }
    function tag(name, r) {
        r = r || {};
        var source = r.source === "ping0" ? "Ping0" : r.source === "ippure" ? "IPPure" : r.source === "ipqs" ? "IPQS" : r.source === "scamalytics" ? "Scamalytics" : "未知源";
        var family = typeof r.ip === "string" && r.ip.indexOf(":") >= 0 ? "IPv6" : /^\d{1,3}(\.\d{1,3}){3}$/.test(r.ip || "") ? "IPv4" : "未知IP";
        return name + " 〖IPQ:" + (valid(r) ? r.score : "待测") + "|" + (valid(r) ? source + "/" + family : "未测") + "|" + (r.attribute || "未知") + "|" + (r.origin || "未知") + "|" + (r.checked_at ? r.checked_at.slice(0, 10) : "未测") + "〗";
    }
    function remap(c, names) {
        (c["proxy-groups"] || []).forEach(function (g) {
            if (Array.isArray(g.proxies)) g.proxies = g.proxies.map(function (n) { return names[n] || n; });
        });
        (c.proxies || []).forEach(function (p) { if (names[p["dialer-proxy"]]) p["dialer-proxy"] = names[p["dialer-proxy"]]; });
        ["listeners", "tunnels"].forEach(function (key) {
            (c[key] || []).forEach(function (p) { if (names[p.proxy]) p.proxy = names[p.proxy]; });
        });
        ["proxy-providers", "rule-providers"].forEach(function (key) {
            Object.keys(c[key] || {}).forEach(function (n) { var p = c[key][n]; if (names[p.proxy]) p.proxy = names[p.proxy]; });
        });
        function rules(items) {
            return items.map(function (rule) {
                if (typeof rule !== "string") return rule;
                var parts = rule.split(","), i = parts[parts.length - 1].trim() === "no-resolve" ? parts.length - 2 : parts.length - 1;
                if (parts.length > 1 && names[parts[i]]) parts[i] = names[parts[i]];
                return parts.join(",");
            });
        }
        if (c.rules) c.rules = rules(c.rules);
        Object.keys(c["sub-rules"] || {}).forEach(function (k) { c["sub-rules"][k] = rules(c["sub-rules"][k]); });
    }
    main = function (config, profileName) {
        var c = previousMain ? (previousMain(config, profileName) || config) : config;
        if (!c || !Array.isArray(c.proxies)) return c;
        var groupNames = groups.map(function (g) { return g[1]; });
        var renamedGroups = {};
        ['⭐ IPPure · 纯净候选','🟢 IPPure · 备用','⭐ IP 风险 · 纯净候选','🟢 IP 风险 · 备用'].forEach(function(name){renamedGroups[name]=groupNames[0];});
        ['📦 IPPure · 日常使用','❓ IPPure · 未检测/失败','📦 IP 风险 · 日常使用','❓ IP 风险 · 未检测/失败'].forEach(function(name){renamedGroups[name]=groupNames[1];});
        (c['proxy-groups']||[]).forEach(function(group){
            if (/^🟢 IP 风险 · 低风险（[<≤][0-9.]+(?:%|分)）$/.test(group.name)) renamedGroups[group.name]=groupNames[0];
        });
        remap(c, renamedGroups);
        var removedNames = groupNames.concat(Object.keys(renamedGroups));
        c["proxy-groups"] = (c["proxy-groups"] || []).filter(function (g) { return removedNames.indexOf(g.name) < 0; });
        c["proxy-groups"].forEach(function (g) { if (Array.isArray(g.proxies)) g.proxies = g.proxies.filter(function (n) { return removedNames.indexOf(n) < 0; }); });
        if (mode === "groups") c.proxies = c.proxies.filter(function (p) { return !suffix.test(p.name); });
        else {
            var undo = {};
            c.proxies.forEach(function (p) { if (suffix.test(p.name)) { var old = p.name; p.name = old.replace(suffix, ""); undo[old] = p.name; } });
            remap(c, undo);
        }
        var buckets = {clean: [], daily: []}, names = {};
        var originals = c.proxies.slice();
        originals.forEach(function (p) {
            if (!p || !p.name || skip.some(function (word) { return p.name.indexOf(word) >= 0; })) return;
            var r = records[fingerprint(p)], n = valid(r) ? tag(p.name, r) : p.name;
            buckets[category(r)].push(n);
            if (mode === "groups" && valid(r)) {
                var clone = JSON.parse(JSON.stringify(p)); clone.name = n; c.proxies.push(clone);
            } else if (mode === "rename") { names[p.name] = n; }
        });
        if (mode === "rename") {
            remap(c, names);
            c.proxies.forEach(function (p) { if (names[p.name]) p.name = names[p.name]; });
        }
        var selectors = c["proxy-groups"].filter(function (g) { return g.type === "select" && Array.isArray(g.proxies) && g.name !== "GLOBAL"; });
        var primary;
        (c.rules || []).some(function (rule) {
            if (typeof rule !== "string") return false;
            var parts = rule.split(",");
            if (parts.length < 2 || !/^(MATCH|FINAL)$/i.test(parts[0].trim())) return false;
            primary = selectors.find(function (g) { return g.name === parts[1].trim(); });
            return !!primary;
        });
        primary = primary || selectors[0];
        c["proxy-groups"].forEach(function (g) {
            if (g === primary || (g.name === "GLOBAL" && g.type === "select" && Array.isArray(g.proxies))) {
                g.proxies = g.proxies.concat(groupNames);
            }
        });
        c["proxy-groups"] = groups.map(function (g) {
            var group = {name: g[1], type: "select", proxies: buckets[g[0]].length ? buckets[g[0]] : ["REJECT"]};
            if (g[0] === "daily") {
                group.type = "url-test";
                group.url = "https://www.gstatic.com/generate_204";
                group.interval = 300;
            }
            return group;
        }).concat(c["proxy-groups"]);
        return c;
    };
})();

