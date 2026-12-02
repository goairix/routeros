//! 当前模式的命令语法供 Tab 和上下文帮助共用。候选只取自固定关键字，无需查询服务或改动草稿。

use rustyline::{
    Context, Helper, Result as LineResult,
    completion::{Completer, Pair},
    highlight::Highlighter,
    hint::Hinter,
    validate::Validator,
};
use std::{
    collections::BTreeSet,
    io::{Error, Result, Write},
    str::SplitWhitespace,
};

const OPERATIONS: &[&str] = &[
    "configure",
    "show wan",
    "show interfaces [NAME]",
    "show protocols bgp neighbor ADDRESS [DESTINATION]",
    "show protocols ospf [DESTINATION]",
    "show protocols ospfv3 [DESTINATION]",
    "show route",
    "show status",
    "show ha",
    "show transaction --request-id ID",
    "confirm ID",
    "exit",
];

pub(super) const SET_DIRECT: &str = "set routing static PREFIX metric N dev INTERFACE";
pub(super) const SET_VIA: &str = "set routing static PREFIX metric N via ADDRESS dev INTERFACE";
const CONFIGURATION: &[&str] = &[
    "run show wan",
    "set wan mode failover",
    "set wan mode balance",
    "set wan preferred LINE",
    "delete wan",
    "set wan ingress INTERFACE",
    "set wan line LINE ipv4 dev INTERFACE",
    "set wan line LINE ipv4 source ADDRESS",
    "set wan line LINE ipv4 gateway ADDRESS",
    "set wan line LINE ipv4 target ADDRESS",
    "set wan line LINE ipv6 dev INTERFACE",
    "set wan line LINE ipv6 source ADDRESS",
    "set wan line LINE ipv6 gateway ADDRESS",
    "set wan line LINE ipv6 target ADDRESS",
    "set nodes NODE wan ingress INTERFACE",
    "set nodes NODE wan line LINE ipv4 dev INTERFACE",
    "set nodes NODE wan line LINE ipv4 source ADDRESS",
    "set nodes NODE wan line LINE ipv4 gateway ADDRESS",
    "set nodes NODE wan line LINE ipv4 target ADDRESS",
    "set nodes NODE wan line LINE ipv6 dev INTERFACE",
    "set nodes NODE wan line LINE ipv6 source ADDRESS",
    "set nodes NODE wan line LINE ipv6 gateway ADDRESS",
    "set nodes NODE wan line LINE ipv6 target ADDRESS",
    "delete wan ingress INTERFACE",
    "delete wan line LINE ipv4 dev INTERFACE",
    "delete wan line LINE ipv4 source ADDRESS",
    "delete wan line LINE ipv4 gateway ADDRESS",
    "delete wan line LINE ipv4 target ADDRESS",
    "delete wan line LINE ipv6 dev INTERFACE",
    "delete wan line LINE ipv6 source ADDRESS",
    "delete wan line LINE ipv6 gateway ADDRESS",
    "delete wan line LINE ipv6 target ADDRESS",
    "delete nodes NODE wan ingress INTERFACE",
    "delete nodes NODE wan line LINE ipv4 dev INTERFACE",
    "delete nodes NODE wan line LINE ipv4 source ADDRESS",
    "delete nodes NODE wan line LINE ipv4 gateway ADDRESS",
    "delete nodes NODE wan line LINE ipv4 target ADDRESS",
    "delete nodes NODE wan line LINE ipv6 dev INTERFACE",
    "delete nodes NODE wan line LINE ipv6 source ADDRESS",
    "delete nodes NODE wan line LINE ipv6 gateway ADDRESS",
    "delete nodes NODE wan line LINE ipv6 target ADDRESS",
    "run show protocols bgp neighbor ADDRESS [DESTINATION]",
    "set protocols bgp local-as ASN",
    "set protocols bgp router-id ID",
    "set protocols bgp neighbor ADDRESS remote-as ASN",
    "set protocols bgp neighbor ADDRESS interface INTERFACE",
    "set protocols bgp neighbor ADDRESS import PREFIX",
    "set protocols bgp neighbor ADDRESS export PREFIX",
    "delete protocols bgp",
    "delete protocols bgp local-as",
    "delete protocols bgp router-id",
    "delete protocols bgp neighbor ADDRESS",
    "delete protocols bgp neighbor ADDRESS remote-as",
    "delete protocols bgp neighbor ADDRESS interface",
    "delete protocols bgp neighbor ADDRESS import PREFIX",
    "delete protocols bgp neighbor ADDRESS export PREFIX",
    "set nodes NODE protocols bgp local-as ASN",
    "set nodes NODE protocols bgp router-id ID",
    "set nodes NODE protocols bgp neighbor ADDRESS remote-as ASN",
    "set nodes NODE protocols bgp neighbor ADDRESS interface INTERFACE",
    "set nodes NODE protocols bgp neighbor ADDRESS import PREFIX",
    "set nodes NODE protocols bgp neighbor ADDRESS export PREFIX",
    "delete nodes NODE protocols bgp",
    "delete nodes NODE protocols bgp local-as",
    "delete nodes NODE protocols bgp router-id",
    "delete nodes NODE protocols bgp neighbor ADDRESS",
    "delete nodes NODE protocols bgp neighbor ADDRESS remote-as",
    "delete nodes NODE protocols bgp neighbor ADDRESS interface",
    "delete nodes NODE protocols bgp neighbor ADDRESS import PREFIX",
    "delete nodes NODE protocols bgp neighbor ADDRESS export PREFIX",
    "run show protocols ospf [DESTINATION]",
    "run show protocols ospfv3 [DESTINATION]",
    "set protocols ospf router-id ID",
    "set protocols ospf area 0.0.0.0 interface INTERFACE",
    "set protocols ospf area 0.0.0.0 interface INTERFACE passive",
    "delete protocols ospf",
    "delete protocols ospf router-id",
    "delete protocols ospf area 0.0.0.0 interface INTERFACE",
    "delete protocols ospf area 0.0.0.0 interface INTERFACE passive",
    "set protocols ospfv3 router-id ID",
    "set protocols ospfv3 area 0.0.0.0 interface INTERFACE",
    "set protocols ospfv3 area 0.0.0.0 interface INTERFACE passive",
    "delete protocols ospfv3",
    "delete protocols ospfv3 router-id",
    "delete protocols ospfv3 area 0.0.0.0 interface INTERFACE",
    "delete protocols ospfv3 area 0.0.0.0 interface INTERFACE passive",
    "set nodes NODE protocols ospf router-id ID",
    "set nodes NODE protocols ospf area 0.0.0.0 interface INTERFACE",
    "set nodes NODE protocols ospf area 0.0.0.0 interface INTERFACE passive",
    "delete nodes NODE protocols ospf",
    "delete nodes NODE protocols ospf router-id",
    "delete nodes NODE protocols ospf area 0.0.0.0 interface INTERFACE",
    "delete nodes NODE protocols ospf area 0.0.0.0 interface INTERFACE passive",
    "set nodes NODE protocols ospfv3 router-id ID",
    "set nodes NODE protocols ospfv3 area 0.0.0.0 interface INTERFACE",
    "set nodes NODE protocols ospfv3 area 0.0.0.0 interface INTERFACE passive",
    "delete nodes NODE protocols ospfv3",
    "delete nodes NODE protocols ospfv3 router-id",
    "delete nodes NODE protocols ospfv3 area 0.0.0.0 interface INTERFACE",
    "delete nodes NODE protocols ospfv3 area 0.0.0.0 interface INTERFACE passive",
    SET_DIRECT,
    SET_VIA,
    "set interfaces INTERFACE address CIDR",
    "set nodes NODE interfaces INTERFACE address CIDR",
    "set ha virtual-address CIDR dev INTERFACE",
    "delete interfaces INTERFACE address CIDR",
    "delete nodes NODE interfaces INTERFACE address CIDR",
    "delete ha virtual-address CIDR dev INTERFACE",
    "delete routing static PREFIX metric N",
    "compare",
    "commit --confirm-within SECONDSs",
    "confirm ID",
    "discard",
    "run show interfaces [NAME]",
    "run show route",
    "run show status",
    "run show ha",
    "run show transaction --request-id ID",
    "exit",
];

/// 大写占位符由管理员填写，方括号表示可省略的末尾参数。
fn parameter(word: &str) -> bool {
    word.trim_start_matches('[')
        .starts_with(|c: char| c.is_ascii_uppercase())
}

/// 消耗光标前已输入的完整词，返回此分支尚可输入的部分。
fn remaining<'a>(syntax: &'a str, words: &[&str]) -> Option<SplitWhitespace<'a>> {
    let mut rest = syntax.split_whitespace();
    for word in words {
        let expected = rest.next()?;
        if !parameter(expected) && expected != *word {
            return None;
        }
    }
    Some(rest)
}

/// 帮助和补全只遍历当前模式允许的语法。命令执行仍以服务及解析器的完整校验为准。
pub(super) struct Commands(&'static [&'static str]);

impl Commands {
    pub(super) fn for_mode(config: bool) -> Self {
        Self(if config { CONFIGURATION } else { OPERATIONS })
    }

    pub(super) fn help(&self, prefix: &[&str], out: &mut impl Write) -> Result<()> {
        let mut found = false;
        for syntax in self.0.iter().filter(|s| remaining(s, prefix).is_some()) {
            writeln!(out, "{syntax}")?;
            found = true;
        }
        if !found {
            return Err(Error::other("未知命令路径，输入 ? 列出当前模式的命令"));
        }
        Ok(())
    }

    fn candidates(&self, line: &str, pos: usize) -> (usize, Vec<Pair>) {
        let (before, after) = line.split_at(pos);
        let typed = before.rsplit(char::is_whitespace).next().unwrap_or("");
        let start = pos - typed.len();
        let path: Vec<_> = before[..start].split_whitespace().collect();
        let suffix = after.split(char::is_whitespace).next().unwrap_or("");
        let words: BTreeSet<_> = self
            .0
            .iter()
            .filter_map(|s| remaining(s, &path)?.next())
            .filter(|s| !parameter(s))
            .collect();
        let candidates = words
            .into_iter()
            .filter_map(|word| {
                // 行编辑器只替换到光标处；已有的后缀和下一个参数必须各保留一次。
                let replacement = word.strip_suffix(suffix)?;
                if !replacement.starts_with(typed) {
                    return None;
                }
                Some(Pair {
                    display: word.to_owned(),
                    replacement: if after.is_empty() {
                        format!("{replacement} ")
                    } else {
                        replacement.to_owned()
                    },
                })
            })
            .collect();
        (start, candidates)
    }
}

impl Completer for Commands {
    type Candidate = Pair;
    fn complete(&self, line: &str, pos: usize, _: &Context<'_>) -> LineResult<(usize, Vec<Pair>)> {
        Ok(self.candidates(line, pos))
    }
}
impl Hinter for Commands {
    type Hint = String;
}
impl Highlighter for Commands {}
impl Validator for Commands {}
impl Helper for Commands {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_only_keywords_in_the_selected_mode_and_preserves_cursor_suffix() {
        let candidates = |config, line: &str, pos| {
            let (start, matches) = Commands::for_mode(config).candidates(line, pos);
            (
                start,
                matches
                    .into_iter()
                    .map(|p| p.replacement)
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(candidates(false, "con", 3).1, ["configure ", "confirm "]);
        assert_eq!(candidates(true, "con", 3).1, ["confirm "]);
        assert_eq!(candidates(false, "show int", 8).1, ["interfaces "]);
        let route = "set routing static 2001:db8::/64 metric 50 ";
        assert_eq!(candidates(true, route, route.len()).1, ["dev ", "via "]);
        for line in [
            "set routing static ",
            "commit --confirm-within ",
            "confirm ",
            "run show invalid ",
            "run show interfaces ",
        ] {
            assert!(candidates(true, line, line.len()).1.is_empty(), "{line}");
        }
        // 光标前有全角空格，切片使用字节偏移；现有词尾、分隔符和后续参数原样保留。
        let line = "run　shw route";
        assert_eq!(
            candidates(true, line, "run　sh".len()),
            ("run　".len(), vec!["sho".to_owned()])
        );
        assert_eq!(candidates(true, "run sh route", 6).1, ["show"]);
    }
}
