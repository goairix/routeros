//! HA 只接受 WAN 分类器已知的 hook 和不会放行转发的语句。具体出口策略由节点与写入回执逐条核对。
use serde_json::{Value, json};
use std::io::{Error, Result};

/// 只剥离已验证的分类器，剩余对象仍须经过原门禁的完整校验。
pub(super) fn separate(rows: &[Value]) -> Result<Vec<Value>> {
    let mut rest = Vec::new();
    let mut tables = 0;
    let mut chains = 0;
    let mut count = 0;
    for row in rows {
        let Some((kind, o)) = row
            .as_object()
            .filter(|r| r.len() == 1)
            .and_then(|m| m.iter().next())
        else {
            return Err(Error::other("invalid nft object"));
        };
        if o["family"] != "inet"
            || (if kind == "table" {
                &o["name"]
            } else {
                &o["table"]
            }) != "routeros_wan"
        {
            rest.push(row.clone());
            continue;
        }
        count += 1;
        let valid = match kind.as_str() {
            "table" => {
                tables += 1;
                true
            }
            "chain" => {
                chains += 1;
                o["name"] == "classify"
                    && o["hook"] == "prerouting"
                    && o["type"] == "filter"
                    && o["prio"] == -150
                    && o["policy"] == "accept"
            }
            "rule" => {
                o["chain"] == "classify"
                    && o["expr"]
                        .as_array()
                        .is_some_and(|expr| expr.iter().all(allowed))
            }
            _ => false,
        };
        if !valid {
            return Err(Error::other(
                "unexpected WAN classifier object in HA namespace",
            ));
        }
    }
    if count != 0 && (tables != 1 || chains != 1) {
        return Err(Error::other("incomplete WAN classifier"));
    }
    Ok(rest)
}
fn allowed(e: &Value) -> bool {
    let Some(map) = e.as_object().filter(|m| m.len() == 1) else {
        return false;
    };
    if map.contains_key("match") || e == &json!({"drop":null}) || e == &json!({"return":null}) {
        return true;
    }
    let Some(m) = map.get("mangle") else {
        return false;
    };
    let key = &m["key"];
    let ct = key == &json!({"ct":{"key":"mark"}});
    if !ct && key != &json!({"meta":{"key":"mark"}}) {
        return false;
    }
    let keep = 0xf0ff_ffffu32;
    let value = &m["value"];
    if !ct && value == &json!({"&":[key,keep]}) {
        return true;
    }
    [1, 2, 3, 5, 6].into_iter().any(|i| {
        let mark = (i as u32) << 24;
        (!ct || i <= 2)
            && (value == &json!({"|":[key,mark]})
                || !ct && value == &json!({"|":[{"&":[key,keep|mark]},mark]}))
    })
}
