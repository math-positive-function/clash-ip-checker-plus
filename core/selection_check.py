"""Validate the uploaded node list against the already running Clash."""
DEFAULT_SKIP = "剩余,重置,到期,有效期,官网,网址,更新,公告,建议,续费,套餐"

def filter_nodes(proxies, config):
    words = [w.strip() for w in config.get("skip_keywords_str", DEFAULT_SKIP).split(",") if w.strip()]
    words += ["续费", "套餐"]
    return [p for p in proxies if not any(word in p.get("name", "") for word in words)]

def validate_selection(proxies, live, selector):
    if not live:
        raise ValueError("Clash 外部控制接口未连通，请检查地址和密钥；尚未开始检测")
    names = [p["name"] for p in proxies]
    missing = [name for name in names if name not in live]
    if missing:
        example = "、".join(missing[:3])
        raise ValueError(
            f"上传的 YAML 与当前 Clash 配置不匹配：{len(names)} 个节点中有 {len(missing)} 个不在当前配置里。"
            f"例如：{example}。请先在 Clash 订阅页启用对应订阅，或上传当前运行配置的 YAML。尚未切换任何节点。"
        )
    group = live.get(selector)
    if not group:
        raise ValueError(f"Clash 中不存在代理组“{selector}”，请在可选配置中填写手动选择组名称")
    if str(group.get("type", "")).lower() not in ("selector", "select"):
        raise ValueError(f"代理组“{selector}”不是手动选择组，请使用 GLOBAL 或其他手动选择组")
    unavailable = [name for name in names if name not in group.get("all", [])]
    if unavailable:
        raise ValueError(f"代理组“{selector}”不包含 {len(unavailable)} 个待测节点，请使用包含这些节点的手动选择组")

