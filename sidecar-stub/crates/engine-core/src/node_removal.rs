//! Provider and node removal with impact preview, source/member replacement,
//! and zero-node routing-split placeholder handoff in one atomic publication.

use super::*;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

type Failure = (u16, &'static str, String);

fn conflict(message: impl Into<String>) -> Failure {
    (409, "state_conflict", message.into())
}

fn invalid_req(message: impl Into<String>) -> Failure {
    (400, "invalid_request", message.into())
}

fn unprocessable(message: impl Into<String>) -> Failure {
    (422, "unsupported_value", message.into())
}

const EMPTY_FILTER_GUARD: &str = "!name(regex: \".*\")";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RemovePlanRequest {
    generation_id: Option<String>,
    group_actions: HashMap<String, GroupRemovalAction>,
    /// `"none"`, `"replace"` or `"placeholder"`.
    direct_action: Option<String>,
    direct_replacement: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum GroupRemovalAction {
    ReplaceProvider {
        provider_id: String,
    },
    ReplaceNodes {
        node_names: Vec<String>,
    },
    Placeholder {
        #[serde(default)]
        keep_empty_group: bool,
    },
    KeepEmpty,
}

/// Checks whether a group's raw filters explicitly name `subtag_name` in `subtag(...)`.
fn group_mentions_subtag(filters: &[String], subtag_name: &str) -> bool {
    for filter in filters {
        let Ok(terms) = crate::group_filter::split_top(filter, "&&") else {
            continue;
        };
        for term in terms {
            let body = term.trim().strip_prefix('!').unwrap_or(term.trim()).trim();
            let Some(args) = body
                .strip_prefix("subtag(")
                .and_then(|rest| rest.strip_suffix(')'))
            else {
                continue;
            };
            let Ok(arguments) = crate::group_filter::split_top(args, ",") else {
                continue;
            };
            for arg in arguments {
                let arg = arg.trim();
                if !arg.starts_with("keyword:")
                    && !arg.starts_with("regex:")
                    && unquote(arg) == subtag_name
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Removes literal node names (`name(...)` / `outbound(...)`), `default:`, and
/// optionally `subtag(...)` / group references across one `.dae` text.
/// An emptied filtered group retains `!name(regex: ".*")` rather than widening
/// to all nodes, while redundant empty guards are dropped when other filter
/// lines remain on the same group.
fn clean_group_memberships(
    content: &str,
    removed_nodes: &HashSet<&str>,
    removed_subtag: Option<&str>,
    removed_groups: &HashSet<String>,
) -> Result<String, String> {
    let mut lines = content.lines().map(str::to_owned).collect::<Vec<_>>();
    let parsed_groups = parse(content).groups;
    // Iterate in reverse so deleting redundant lines never shifts earlier group ranges.
    for group in parsed_groups.into_iter().rev() {
        let start = group.line as usize - 1;
        let end = (start + 1..lines.len())
            .find(|index| memberships::uncomment(&lines[*index]).0.trim() == "}")
            .ok_or("策略组配置块不完整")?;

        let mut filter_line_indices = Vec::new();
        let mut emptied_filter_indices = Vec::new();

        for idx in start + 1..end {
            let (code, comment) = memberships::uncomment(&lines[idx]);
            let trimmed = code.trim();
            let Some(filter) = trimmed.strip_prefix("filter:").map(str::trim) else {
                if let Some(def_val) = trimmed.strip_prefix("default:") {
                    let target = unquote(def_val.trim());
                    if removed_nodes.contains(target.as_str()) || removed_groups.contains(&target) {
                        lines[idx] = if comment.is_empty() {
                            String::new()
                        } else {
                            format!(
                                "{}{}",
                                &code[..code.len() - code.trim_start().len()],
                                comment
                            )
                        };
                    }
                }
                continue;
            };

            filter_line_indices.push(idx);
            let terms = crate::group_filter::split_top(filter, "&&")?;
            let mut changed = false;
            let mut line_emptied = false;
            let mut rewritten = Vec::with_capacity(terms.len());

            for term in terms {
                let term_trimmed = term.trim();
                let (negated, body) = match term_trimmed.strip_prefix('!') {
                    Some(rest) => (true, rest.trim()),
                    None => (false, term_trimmed),
                };

                if !negated {
                    if let Some((call, args)) = ["outbound", "name"].into_iter().find_map(|call| {
                        body.strip_prefix(&format!("{call}("))
                            .and_then(|v| v.strip_suffix(')'))
                            .map(|args| (call, args))
                    }) {
                        let arguments = crate::group_filter::split_top(args, ",")?;
                        let kept = arguments
                            .iter()
                            .copied()
                            .filter(|arg| {
                                let trimmed_arg = arg.trim();
                                if trimmed_arg.starts_with("keyword:")
                                    || trimmed_arg.starts_with("regex:")
                                {
                                    return true;
                                }
                                let val = unquote(trimmed_arg);
                                !removed_nodes.contains(val.as_str())
                                    && !(call == "outbound" && removed_groups.contains(&val))
                            })
                            .collect::<Vec<_>>();
                        if kept.len() != arguments.len() {
                            changed = true;
                            if kept.is_empty() {
                                line_emptied = true;
                                rewritten.push(EMPTY_FILTER_GUARD.to_owned());
                            } else {
                                rewritten.push(format!("{call}({})", kept.join(", ")));
                            }
                            continue;
                        }
                        rewritten.push(term_trimmed.to_owned());
                        continue;
                    }
                }

                if let Some(sub_to_remove) = removed_subtag {
                    if let Some(args) = body
                        .strip_prefix("subtag(")
                        .and_then(|v| v.strip_suffix(')'))
                    {
                        let arguments = crate::group_filter::split_top(args, ",")?;
                        let kept = arguments
                            .iter()
                            .copied()
                            .filter(|arg| {
                                let trimmed_arg = arg.trim();
                                trimmed_arg.starts_with("keyword:")
                                    || trimmed_arg.starts_with("regex:")
                                    || unquote(trimmed_arg) != sub_to_remove
                            })
                            .collect::<Vec<_>>();
                        if kept.len() != arguments.len() {
                            changed = true;
                            if kept.is_empty() {
                                if negated {
                                    // `!subtag('deleted')` matches every remaining node; drop the redundant term
                                    // if other terms exist, or match all nodes.
                                    rewritten.push("name(regex: \".*\")".to_owned());
                                } else {
                                    line_emptied = true;
                                    rewritten.push(EMPTY_FILTER_GUARD.to_owned());
                                }
                            } else {
                                rewritten.push(format!(
                                    "{}subtag({})",
                                    if negated { "!" } else { "" },
                                    kept.join(", ")
                                ));
                            }
                            continue;
                        }
                    }
                }

                if !removed_groups.is_empty() {
                    if let Some(args) = body
                        .strip_prefix("group(")
                        .and_then(|v| v.strip_suffix(')'))
                    {
                        let arguments = crate::group_filter::split_top(args, ",")?;
                        let mut any_dropped = false;
                        let mut kept_args = Vec::new();
                        for arg in arguments {
                            let parts: Vec<String> = unquote(arg)
                                .split('|')
                                .map(str::trim)
                                .filter(|g| !g.is_empty())
                                .filter(|g| {
                                    let drop = removed_groups.contains(*g);
                                    if drop {
                                        any_dropped = true;
                                    }
                                    !drop
                                })
                                .map(str::to_owned)
                                .collect();
                            if !parts.is_empty() {
                                if parts.len() == 1 {
                                    kept_args.push(routing_handoff::quote_dae_name(&parts[0]));
                                } else {
                                    kept_args.push(routing_handoff::quote_dae_name(
                                        &parts.join("|"),
                                    ));
                                }
                            }
                        }
                        if any_dropped {
                            changed = true;
                            if kept_args.is_empty() {
                                if negated {
                                    rewritten.push("name(regex: \".*\")".to_owned());
                                } else {
                                    line_emptied = true;
                                    rewritten.push(EMPTY_FILTER_GUARD.to_owned());
                                }
                            } else {
                                rewritten.push(format!(
                                    "{}group({})",
                                    if negated { "!" } else { "" },
                                    kept_args.join(", ")
                                ));
                            }
                            continue;
                        }
                    }
                }

                rewritten.push(term_trimmed.to_owned());
            }

            if line_emptied {
                emptied_filter_indices.push(idx);
            }
            if !changed {
                continue;
            }
            let next = rewritten.join(" && ");
            let prefix = &code[..code.find("filter:").unwrap() + "filter:".len()];
            lines[idx] = format!(
                "{prefix} {next}{}{comment}",
                if comment.is_empty() { "" } else { " " }
            );
        }

        // If at least one filter line on this group survived without emptying, remove
        // redundant emptied lines so the file stays clean without `!name(regex: ".*")`.
        if !emptied_filter_indices.is_empty()
            && emptied_filter_indices.len() < filter_line_indices.len()
        {
            for idx in emptied_filter_indices.into_iter().rev() {
                lines.remove(idx);
            }
        }
    }

    let mut next = lines.join("\n");
    if content.ends_with('\n') {
        next.push('\n');
    }
    Ok(next)
}

/// Replaces one group's filter lines (and updates `default:` when stale).
fn replace_group_filters_in_sources(
    sources: &mut [(String, String)],
    group_name: &str,
    new_filters: &[String],
    first_member: Option<&str>,
    removed_nodes: &HashSet<&str>,
) -> Result<bool, String> {
    for (_, content) in sources.iter_mut() {
        let parsed = parse(content);
        let Some(raw_group) = parsed.groups.iter().find(|g| g.name == group_name) else {
            continue;
        };
        let lines = content.lines().map(str::to_owned).collect::<Vec<_>>();
        let start = raw_group.line as usize - 1;
        let end = (start + 1..lines.len())
            .find(|idx| memberships::uncomment(&lines[*idx]).0.trim() == "}")
            .ok_or_else(|| format!("策略组 `{group_name}` 配置块不完整"))?;

        let inner_indent = lines[start + 1..end]
            .iter()
            .find(|line| {
                let (code, _) = memberships::uncomment(line);
                !code.trim().is_empty()
            })
            .map(|line| line[..line.len() - line.trim_start().len()].to_owned())
            .unwrap_or_else(|| {
                let head_indent =
                    &lines[start][..lines[start].len() - lines[start].trim_start().len()];
                format!("{head_indent}  ")
            });

        let mut new_body: Vec<String> = Vec::new();
        let mut inserted_filters = false;
        for line in &lines[start + 1..end] {
            let (code, comment) = memberships::uncomment(line);
            let trimmed = code.trim();
            if trimmed.starts_with("filter:") {
                if !inserted_filters {
                    for f in new_filters {
                        new_body.push(format!("{inner_indent}filter: {f}"));
                    }
                    inserted_filters = true;
                }
                continue;
            }
            if let Some(def_val) = trimmed.strip_prefix("default:") {
                let current_def = unquote(def_val.trim());
                if removed_nodes.contains(current_def.as_str()) {
                    if let Some(first) = first_member {
                        let comment_suffix = if comment.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", comment.trim_start())
                        };
                        new_body.push(format!(
                            "{inner_indent}default: {}{comment_suffix}",
                            routing_handoff::quote_dae_name(first)
                        ));
                    }
                    continue;
                }
            }
            new_body.push(line.clone());
        }
        if !inserted_filters {
            let mut with_filters: Vec<String> = new_filters
                .iter()
                .map(|f| format!("{inner_indent}filter: {f}"))
                .collect();
            with_filters.extend(new_body);
            new_body = with_filters;
        }

        let mut rebuilt = Vec::with_capacity(lines.len() + new_filters.len());
        rebuilt.extend_from_slice(&lines[..=start]);
        rebuilt.extend(new_body);
        rebuilt.extend_from_slice(&lines[end..]);
        let mut out = rebuilt.join("\n");
        if content.ends_with('\n') {
            out.push('\n');
        }
        *content = out;
        return Ok(true);
    }
    Ok(false)
}

/// Rewrites `subtag(old_tag)` terms on `group_name` to `subtag(new_tag)` while
/// preserving compound region filters (e.g. `subtag(old) && name(keyword: HK)`),
/// returning `true` when at least one `subtag` term was rewritten.
fn try_retarget_group_subtag(
    sources: &mut [(String, String)],
    group_name: &str,
    old_tag: &str,
    new_tag: &str,
) -> Result<bool, String> {
    let quoted_new = routing_handoff::quote_dae_name(new_tag);
    for (_, content) in sources.iter_mut() {
        let parsed = parse(content);
        let Some(raw_group) = parsed.groups.iter().find(|g| g.name == group_name) else {
            continue;
        };
        let mut lines = content.lines().map(str::to_owned).collect::<Vec<_>>();
        let start = raw_group.line as usize - 1;
        let end = (start + 1..lines.len())
            .find(|idx| memberships::uncomment(&lines[*idx]).0.trim() == "}")
            .ok_or_else(|| format!("策略组 `{group_name}` 配置块不完整"))?;
        let mut any_rewritten = false;

        for line in &mut lines[start + 1..end] {
            let (code, comment) = memberships::uncomment(line);
            let trimmed = code.trim();
            let Some(filter) = trimmed.strip_prefix("filter:").map(str::trim) else {
                continue;
            };
            let terms = crate::group_filter::split_top(filter, "&&")?;
            let mut line_changed = false;
            let mut next_terms = Vec::with_capacity(terms.len());
            for term in terms {
                let term_trimmed = term.trim();
                if let Some(args) = term_trimmed
                    .strip_prefix("subtag(")
                    .and_then(|v| v.strip_suffix(')'))
                {
                    let arguments = crate::group_filter::split_top(args, ",")?;
                    let mut term_changed = false;
                    let mut next_args = Vec::new();
                    for arg in arguments {
                        let arg_t = arg.trim();
                        if !arg_t.starts_with("keyword:")
                            && !arg_t.starts_with("regex:")
                            && unquote(arg_t) == old_tag
                        {
                            term_changed = true;
                            if !next_args.iter().any(|existing: &String| unquote(existing) == new_tag)
                            {
                                next_args.push(quoted_new.clone());
                            }
                        } else if !next_args
                            .iter()
                            .any(|existing: &String| unquote(existing) == unquote(arg_t))
                        {
                            next_args.push(arg_t.to_owned());
                        }
                    }
                    if term_changed {
                        line_changed = true;
                        any_rewritten = true;
                        next_terms.push(format!("subtag({})", next_args.join(", ")));
                        continue;
                    }
                }
                next_terms.push(term_trimmed.to_owned());
            }
            if line_changed {
                let prefix = &code[..code.find("filter:").unwrap() + "filter:".len()];
                *line = format!(
                    "{prefix} {}{}{comment}",
                    next_terms.join(" && "),
                    if comment.is_empty() { "" } else { " " }
                );
            }
        }

        if any_rewritten {
            let mut out = lines.join("\n");
            if content.ends_with('\n') {
                out.push('\n');
            }
            *content = out;
            return Ok(true);
        }
    }
    Ok(false)
}

fn summarize_group_references(
    group_name: &str,
    config: &Config,
    resources: &crate::rules_runtime::Snapshot,
) -> Vec<String> {
    let mut refs = Vec::new();
    let (mode, mode_target) = routing_handoff::detect_outbound_mode(&config.content);
    if mode == "global" && mode_target.as_deref() == Some(group_name) {
        refs.push("活动页全局出站".to_owned());
    }
    let rule_hits = config
        .rules
        .iter()
        .filter(|r| {
            r.line > 0
                && r.outbound == group_name
                && !(mode == "global"
                    && mode_target.as_deref() == Some(group_name)
                    && r.expression.starts_with("l4proto("))
        })
        .count();
    if rule_hits > 0 {
        refs.push(format!("路由分流规则 {rule_hits} 条"));
    }
    if config.fallback.outbound == group_name {
        refs.push("默认兜底路由 (fallback)".to_owned());
    }
    for other in &config.groups {
        if other.name == group_name {
            continue;
        }
        if other.dialer.as_deref() == Some(group_name)
            || other.landing.as_deref() == Some(group_name)
        {
            refs.push(format!("链式出站 {}", other.name));
        } else if other.final_outbound.as_deref() == Some(group_name)
            || other.members.iter().any(|m| m == group_name)
        {
            refs.push(format!("嵌套出站 {}", other.name));
        }
    }
    for b in &resources.document.bindings {
        if b.outbound == group_name {
            refs.push(format!("分类分流 · {}", b.name));
        }
    }
    for r in &resources.document.resolvers {
        if r.outbound == group_name {
            refs.push(format!("DNS 上游 · {}", r.name));
        }
    }
    for p in &resources.document.providers {
        if p.outbound == group_name {
            refs.push(format!("规则集下载 · {}", p.name));
        }
    }
    if crate::geodata_updates::uses_download_group(group_name) {
        refs.push("地理数据更新出站".to_owned());
    }
    refs
}

fn collect_direct_node_references(
    removed_names: &HashSet<&str>,
    config: &Config,
    resources: &crate::rules_runtime::Snapshot,
) -> Vec<Value> {
    let mut direct = Vec::new();
    let (mode, mode_target) = routing_handoff::detect_outbound_mode(&config.content);
    let mut mode_line_matched = false;
    if mode == "global" {
        if let Some(target) = mode_target.as_deref() {
            if removed_names.contains(target) {
                mode_line_matched = true;
                direct.push(json!({
                    "kind": "global_mode",
                    "id": "global_mode",
                    "label": "活动页全局出站",
                    "current_outbound": target,
                    "requires_proxy": false,
                    "allow_block": false,
                }));
            }
        }
    }
    for rule in config.rules.iter().filter(|r| r.line > 0) {
        if !removed_names.contains(rule.outbound.as_str()) {
            continue;
        }
        if mode_line_matched && rule.expression.starts_with("l4proto(tcp, udp)") {
            mode_line_matched = false;
            continue;
        }
        let cond = routing_handoff::split_arrow(&rule.expression)
            .map(|(c, _)| c.trim())
            .unwrap_or(&rule.expression);
        direct.push(json!({
            "kind": "routing_rule",
            "id": rule.id,
            "label": format!("路由规则 #{} · {}", rule.line, cond),
            "current_outbound": rule.outbound,
            "requires_proxy": false,
            "allow_block": true,
        }));
    }
    if removed_names.contains(config.fallback.outbound.as_str()) {
        direct.push(json!({
            "kind": "routing_fallback",
            "id": "fallback",
            "label": "默认兜底路由 (fallback)",
            "current_outbound": config.fallback.outbound,
            "requires_proxy": false,
            "allow_block": true,
        }));
    }
    for group in &config.groups {
        if let Some(via) = group.dialer.as_deref() {
            if removed_names.contains(via) {
                direct.push(json!({
                    "kind": "chain_hop",
                    "id": format!("chain-dialer-{}", group.name),
                    "label": format!("链式出站 {}（前置）", group.name),
                    "current_outbound": via,
                    "requires_proxy": true,
                    "allow_block": false,
                }));
            }
        }
        if let Some(exit) = group.landing.as_deref() {
            if removed_names.contains(exit) {
                direct.push(json!({
                    "kind": "chain_hop",
                    "id": format!("chain-landing-{}", group.name),
                    "label": format!("链式出站 {}（落地）", group.name),
                    "current_outbound": exit,
                    "requires_proxy": true,
                    "allow_block": false,
                }));
            }
        }
        if let Some(fin) = group.final_outbound.as_deref() {
            if removed_names.contains(fin) {
                direct.push(json!({
                    "kind": "group_final",
                    "id": format!("group-final-{}", group.name),
                    "label": format!("策略组 {} 故障兜底", group.name),
                    "current_outbound": fin,
                    "requires_proxy": false,
                    "allow_block": true,
                }));
            }
        }
    }
    for b in &resources.document.bindings {
        if removed_names.contains(b.outbound.as_str()) {
            direct.push(json!({
                "kind": "binding",
                "id": b.id,
                "label": format!("分类分流 · {}", b.name),
                "current_outbound": b.outbound,
                "requires_proxy": false,
                "allow_block": true,
            }));
        }
    }
    for r in &resources.document.resolvers {
        if removed_names.contains(r.outbound.as_str()) {
            direct.push(json!({
                "kind": "resolver",
                "id": r.id,
                "label": format!("DNS 服务器 · {}", r.name),
                "current_outbound": r.outbound,
                "requires_proxy": false,
                "allow_block": false,
            }));
        }
    }
    for p in &resources.document.providers {
        if removed_names.contains(p.outbound.as_str()) {
            direct.push(json!({
                "kind": "rule_provider",
                "id": p.id,
                "label": format!("规则集下载 · {}", p.name),
                "current_outbound": p.outbound,
                "requires_proxy": false,
                "allow_block": false,
            }));
        }
    }
    direct
}

pub(crate) fn provider_removal_plan(id: &str) -> Result<String, Failure> {
    build_removal_plan(id, true)
}

pub(crate) fn node_removal_plan(id: &str) -> Result<String, Failure> {
    build_removal_plan(id, false)
}

fn build_removal_plan(id: &str, whole_provider: bool) -> Result<String, Failure> {
    let _serial = crate::rules_runtime::APPLY
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    refresh();
    let config = current();
    let resources = crate::rules_runtime::current();
    let summaries = crate::providers::provider_summaries();

    let mut removed_subtag: Option<&str> = None;
    if whole_provider {
        let Some((_, kind, _)) = summaries.iter().find(|(name, _, _)| name == id) else {
            return Err((
                404,
                "resource_not_found",
                "节点来源已不存在，请刷新列表".into(),
            ));
        };
        if *kind == "subscription" || *kind == "inline" {
            removed_subtag = Some(id);
        }
    }

    let target_name = if whole_provider {
        id
    } else {
        id.strip_prefix("node-").unwrap_or(id)
    };
    let removed_nodes: Vec<Node> = config
        .nodes
        .iter()
        .filter(|node| {
            if whole_provider {
                node.provider.as_deref() == Some(id)
            } else {
                node.name == target_name
            }
        })
        .cloned()
        .collect();

    if removed_nodes.is_empty() && !whole_provider {
        return Err((
            404,
            "resource_not_found",
            "节点已不存在，请刷新列表".into(),
        ));
    }
    if removed_nodes.iter().any(|node| node.provider.is_none()) {
        return Err((
            404,
            "capability_not_supported",
            "该节点在配置文件中声明，请在配置页删除".into(),
        ));
    }

    let removed_names: HashSet<&str> = removed_nodes.iter().map(|n| n.name.as_str()).collect();
    let remaining_nodes: Vec<Node> = config
        .nodes
        .iter()
        .filter(|n| !removed_names.contains(n.name.as_str()))
        .cloned()
        .collect();

    let mut remaining_providers = Vec::new();
    for (pname, pkind, _) in &summaries {
        if whole_provider && pname == id {
            continue;
        }
        let count = remaining_nodes
            .iter()
            .filter(|n| n.provider.as_deref() == Some(pname.as_str()))
            .count();
        if count > 0 {
            remaining_providers.push(json!({
                "id": pname,
                "name": pname,
                "kind": pkind,
                "node_count": count,
            }));
        }
    }
    let config_authored_count = remaining_nodes
        .iter()
        .filter(|n| n.provider.is_none())
        .count();

    // Simulate clean membership + subtag removal across sources to classify groups.
    let mut sim_sources = vec![(SOURCE_PATH.to_owned(), config.content.clone())];
    sim_sources.extend(config.include_contents.iter().cloned());
    let empty_removed_groups = HashSet::new();
    for (_, content) in &mut sim_sources {
        if let Ok(cleaned) =
            clean_group_memberships(content, &removed_names, removed_subtag, &empty_removed_groups)
        {
            *content = cleaned;
        }
    }
    let mut raw_before = parse(&config.content).groups;
    for (_, extra) in &config.include_contents {
        raw_before.extend(parse(extra).groups);
    }
    let mut sim_parsed = parse(&sim_sources[0].1);
    let sim_overlay: HashMap<String, String> = sim_sources.iter().skip(1).cloned().collect();
    merge_includes(&mut sim_parsed, &sim_overlay);
    let mut sim_diags = Vec::new();
    let sim_groups = resolve_groups(&sim_parsed.groups, &remaining_nodes, &mut sim_diags);

    let mut unaffected_groups = Vec::new();
    let mut shrinking_groups = Vec::new();
    let mut emptied_groups = Vec::new();

    for group in &config.groups {
        if group.dialer.is_some() {
            continue;
        }
        let raw_filters = raw_before
            .iter()
            .find(|g| g.name == group.name)
            .map(|g| g.filters.as_slice())
            .unwrap_or(&[]);
        let mentions_sub =
            removed_subtag.is_some_and(|tag| group_mentions_subtag(raw_filters, tag));
        let had_removed_member = group
            .members
            .iter()
            .any(|m| removed_names.contains(m.as_str()));
        let was_affected = mentions_sub || had_removed_member;

        let after_count = sim_groups
            .iter()
            .find(|g| g.name == group.name)
            .map_or(0, |g| g.members.len());

        if was_affected && after_count == 0 {
            let refs = summarize_group_references(&group.name, &config, &resources);
            emptied_groups.push(json!({
                "name": group.name,
                "policy": group.policy.native(),
                "before_count": group.members.len(),
                "reference_count": refs.len(),
                "references": refs,
            }));
        } else if was_affected && after_count > 0 {
            shrinking_groups.push(json!({
                "name": group.name,
                "before_count": group.members.len(),
                "after_count": after_count,
            }));
        } else if after_count > 0 {
            unaffected_groups.push(json!({
                "name": group.name,
                "policy": group.policy.native(),
                "member_count": after_count,
            }));
        }
    }

    let direct_references = collect_direct_node_references(&removed_names, &config, &resources);
    let remaining_node_items: Vec<Value> = remaining_nodes
        .iter()
        .map(|n| {
            json!({
                "id": format!("node-{}", n.name),
                "name": n.name,
                "protocol": n.protocol,
                "provider_id": n.provider,
                "subscription_tag": n.subscription_tag,
            })
        })
        .collect();

    Ok(json!({
        "generation_id": config.generation,
        "resource_revision": resources.revision,
        "target_kind": if whole_provider { "provider" } else { "node" },
        "target_id": id,
        "target_name": target_name,
        "removed_node_count": removed_nodes.len(),
        "remaining_node_count": remaining_nodes.len(),
        "config_authored_node_count": config_authored_count,
        "remaining_providers": remaining_providers,
        "remaining_nodes": remaining_node_items,
        "unaffected_groups": unaffected_groups,
        "shrinking_groups": shrinking_groups,
        "emptied_groups": emptied_groups,
        "direct_references": direct_references,
    })
    .to_string())
}

pub(crate) fn delete_managed_node(id: &str) -> Result<String, Failure> {
    execute_managed_removal(id, false, None)
}

pub(crate) fn delete_managed_provider(id: &str) -> Result<String, Failure> {
    execute_managed_removal(id, true, None)
}

pub(crate) fn remove_managed_provider_with_plan(id: &str, body: &str) -> Result<String, Failure> {
    let req: RemovePlanRequest = if body.trim().is_empty() {
        RemovePlanRequest::default()
    } else {
        serde_json::from_str(body).map_err(|e| invalid_req(format!("请求 JSON 无效：{e}")))?
    };
    execute_managed_removal(id, true, Some(req))
}

pub(crate) fn remove_managed_node_with_plan(id: &str, body: &str) -> Result<String, Failure> {
    let req: RemovePlanRequest = if body.trim().is_empty() {
        RemovePlanRequest::default()
    } else {
        serde_json::from_str(body).map_err(|e| invalid_req(format!("请求 JSON 无效：{e}")))?
    };
    execute_managed_removal(id, false, Some(req))
}

fn execute_managed_removal(
    id: &str,
    whole_provider: bool,
    plan_req: Option<RemovePlanRequest>,
) -> Result<String, Failure> {
    let _geodata = crate::geodata_updates::WRITE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _serial = crate::rules_runtime::APPLY
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    refresh();
    let mut config = write_current();

    if let Some(expected_gen) = plan_req.as_ref().and_then(|r| r.generation_id.as_deref()) {
        if expected_gen != config.generation {
            return Err(conflict("配置、订阅或出站已变更，请刷新移除弹窗后重试"));
        }
    }

    let summaries = crate::providers::provider_summaries();
    let mut removed_subtag: Option<&str> = None;
    if whole_provider {
        let Some((_, kind, _)) = summaries.iter().find(|(name, _, _)| name == id) else {
            return Err((
                404,
                "resource_not_found",
                "节点来源已不存在，请刷新列表".into(),
            ));
        };
        if *kind == "subscription" || *kind == "inline" {
            removed_subtag = Some(id);
        }
    }

    let target_name = id.strip_prefix("node-").unwrap_or(id);
    let nodes: Vec<Node> = config
        .nodes
        .iter()
        .filter(|node| {
            if whole_provider {
                node.provider.as_deref() == Some(id)
            } else {
                node.name == target_name
            }
        })
        .cloned()
        .collect();
    if nodes.is_empty() && !whole_provider {
        return Err((404, "resource_not_found", "节点已不存在，请刷新列表".into()));
    }
    if nodes.iter().any(|node| node.provider.is_none()) {
        return Err((
            404,
            "capability_not_supported",
            "该节点在配置文件中声明，请在配置页删除".into(),
        ));
    }

    let names_to_remove: Vec<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
    let removed_set: HashSet<&str> = names_to_remove.iter().copied().collect();
    let removed_strings: Vec<String> = names_to_remove.iter().map(|s| (*s).to_owned()).collect();
    let remaining_nodes: Vec<Node> = config
        .nodes
        .iter()
        .filter(|node| !removed_set.contains(node.name.as_str()))
        .cloned()
        .collect();

    let active_resources = crate::rules_runtime::current();

    // Legacy `DELETE` without a removal plan preserves strict reference refusal.
    if plan_req.is_none() {
        let mut references = config
            .rules
            .iter()
            .filter(|rule| rule.line > 0)
            .chain(std::iter::once(&config.fallback))
            .filter(|rule| removed_set.contains(rule.outbound.as_str()))
            .map(|rule| format!("路由规则 {}", rule.line))
            .collect::<Vec<_>>();
        references.extend(
            config
                .groups
                .iter()
                .filter(|group| {
                    [&group.final_outbound, &group.dialer, &group.landing]
                        .into_iter()
                        .any(|value| {
                            value
                                .as_deref()
                                .is_some_and(|name| removed_set.contains(name))
                        })
                })
                .map(|group| format!("出站 {}", group.name)),
        );
        references.extend(
            active_resources
                .document
                .bindings
                .iter()
                .filter(|b| removed_set.contains(b.outbound.as_str()))
                .map(|b| format!("路由绑定 {}", b.name)),
        );
        references.extend(
            active_resources
                .document
                .resolvers
                .iter()
                .filter(|r| removed_set.contains(r.outbound.as_str()))
                .map(|r| format!("DNS 服务器 {}", r.name)),
        );
        references.extend(
            active_resources
                .document
                .providers
                .iter()
                .filter(|r| removed_set.contains(r.outbound.as_str()))
                .map(|r| format!("规则集 {}", r.name)),
        );
        if !references.is_empty() {
            return Err(conflict(format!(
                "节点仍被{}引用，请先更换引用再删除",
                references.join("、")
            )));
        }
    }

    let mut originals = vec![(SOURCE_PATH.to_owned(), config.content.clone())];
    originals.extend(config.include_contents.iter().cloned());
    for (path, content) in &originals {
        if fs::read_to_string(data_dir().join(path)).ok().as_deref() != Some(content) {
            return Err(conflict("配置文件已被外部修改，请先重载后再删除"));
        }
    }

    let mut sources = originals.clone();
    let mut doc = active_resources.document.clone();
    let mut handoff_slots: Vec<routing_handoff::HandoffSlot> = Vec::new();
    let mut geodata_groups_to_park: Vec<String> = Vec::new();
    let mut removed_groups: HashSet<String> = HashSet::new();
    let source_provider_label = if whole_provider {
        Some(id)
    } else {
        nodes.first().and_then(|n| n.provider.as_deref())
    };

    if let Some(req) = &plan_req {
        // 1. Apply per-group actions (replace provider, replace nodes, or park placeholder).
        for (group_name, action) in &req.group_actions {
            if !config.groups.iter().any(|g| &g.name == group_name) {
                return Err(conflict(format!("策略组 `{group_name}` 已不存在，请刷新后重试")));
            }
            match action {
                GroupRemovalAction::ReplaceProvider { provider_id } => {
                    if whole_provider && provider_id == id {
                        return Err(unprocessable("替代来源不能是当前正在删除的订阅"));
                    }
                    let provider_nodes: Vec<&Node> = remaining_nodes
                        .iter()
                        .filter(|n| {
                            n.provider.as_deref() == Some(provider_id.as_str())
                                || n.subscription_tag.as_deref() == Some(provider_id.as_str())
                        })
                        .collect();
                    if provider_nodes.is_empty() {
                        return Err(conflict(format!(
                            "替代来源 `{provider_id}` 当前没有可用节点"
                        )));
                    }
                    let is_managed_subtag = summaries.iter().any(|(pname, pkind, _)| {
                        pname == provider_id && (*pkind == "subscription" || *pkind == "inline")
                    });
                    if is_managed_subtag {
                        let retargeted = removed_subtag
                            .map(|old_tag| {
                                try_retarget_group_subtag(
                                    &mut sources,
                                    group_name,
                                    old_tag,
                                    provider_id,
                                )
                            })
                            .transpose()
                            .map_err(conflict)?
                            .unwrap_or(false);

                        // Clean any removed literal node names and check if the retargeted filter
                        // actually matches >= 1 node from `remaining_nodes`.
                        for (_, content) in &mut sources {
                            *content = clean_group_memberships(
                                content,
                                &removed_set,
                                removed_subtag,
                                &removed_groups,
                            )
                            .map_err(conflict)?;
                        }
                        let matched_after = if retargeted {
                            let mut check_parsed = parse(&sources[0].1);
                            let check_overlay: HashMap<_, _> =
                                sources.iter().skip(1).cloned().collect();
                            merge_includes(&mut check_parsed, &check_overlay);
                            let mut diags = Vec::new();
                            let resolved =
                                resolve_groups(&check_parsed.groups, &remaining_nodes, &mut diags);
                            resolved
                                .iter()
                                .find(|g| &g.name == group_name)
                                .map_or(0, |g| g.members.len())
                        } else {
                            0
                        };
                        if matched_after == 0 {
                            let sub_filter = format!(
                                "subtag({})",
                                routing_handoff::quote_dae_name(provider_id)
                            );
                            replace_group_filters_in_sources(
                                &mut sources,
                                group_name,
                                &[sub_filter],
                                provider_nodes.first().map(|n| n.name.as_str()),
                                &removed_set,
                            )
                            .map_err(conflict)?;
                        }
                    } else {
                        // Inline or custom node source without a subscription tag: bind its nodes.
                        let quoted_nodes: Vec<String> = provider_nodes
                            .iter()
                            .map(|n| routing_handoff::quote_dae_name(&n.name))
                            .collect();
                        let name_filter = format!("name({})", quoted_nodes.join(", "));
                        replace_group_filters_in_sources(
                            &mut sources,
                            group_name,
                            &[name_filter],
                            provider_nodes.first().map(|n| n.name.as_str()),
                            &removed_set,
                        )
                        .map_err(conflict)?;
                    }
                }
                GroupRemovalAction::ReplaceNodes { node_names } => {
                    if node_names.is_empty() {
                        return Err(invalid_req(format!(
                            "请为策略组 `{group_name}` 至少选择一个替代节点"
                        )));
                    }
                    let mut unique = Vec::new();
                    for name in node_names {
                        if !remaining_nodes.iter().any(|n| &n.name == name) {
                            return Err(conflict(format!(
                                "替代节点 `{name}` 不存在或属于待移除来源"
                            )));
                        }
                        if !unique.iter().any(|seen: &String| seen == name) {
                            unique.push(name.clone());
                        }
                    }
                    let quoted: Vec<String> = unique
                        .iter()
                        .map(|n| routing_handoff::quote_dae_name(n))
                        .collect();
                    let filter = format!("name({})", quoted.join(", "));
                    replace_group_filters_in_sources(
                        &mut sources,
                        group_name,
                        &[filter],
                        unique.first().map(String::as_str),
                        &removed_set,
                    )
                    .map_err(conflict)?;
                }
                GroupRemovalAction::Placeholder { keep_empty_group } => {
                    // Recursively find all chains depending on this emptied group (including
                    // multi-level chains like C2 -> C1 -> G) and park them first so
                    // proxy_chain::validate never sees dangling chain references.
                    let dependent_chains = collect_dependent_chains_recursive(
                        &config.groups,
                        &[group_name.as_str()],
                        &HashSet::new(),
                    );
                    for chain_name in dependent_chains {
                        if removed_groups.insert(chain_name.clone()) {
                            if let Some(slot) = routing_handoff::capture_and_park_outbounds(
                                &chain_name,
                                "group",
                                source_provider_label,
                                std::slice::from_ref(&chain_name),
                                false,
                                &mut sources,
                                &mut doc,
                                &mut geodata_groups_to_park,
                            )
                            .map_err(conflict)?
                            {
                                handoff_slots.push(slot);
                            }
                            for (_, content) in &mut sources {
                                let (updated, _) = routing_handoff::remove_group_declaration(
                                    content,
                                    &chain_name,
                                )
                                .map_err(conflict)?;
                                *content = updated;
                            }
                        }
                    }

                    if let Some(slot) = routing_handoff::capture_and_park_outbounds(
                        group_name,
                        "group",
                        source_provider_label,
                        std::slice::from_ref(group_name),
                        *keep_empty_group,
                        &mut sources,
                        &mut doc,
                        &mut geodata_groups_to_park,
                    )
                    .map_err(conflict)?
                    {
                        handoff_slots.push(slot);
                    }
                    if *keep_empty_group {
                        replace_group_filters_in_sources(
                            &mut sources,
                            group_name,
                            &[EMPTY_FILTER_GUARD.to_owned()],
                            None,
                            &removed_set,
                        )
                        .map_err(conflict)?;
                    } else {
                        removed_groups.insert(group_name.clone());
                        for (_, content) in &mut sources {
                            let (updated, _) =
                                routing_handoff::remove_group_declaration(content, group_name)
                                    .map_err(conflict)?;
                            *content = updated;
                        }
                    }
                }
                GroupRemovalAction::KeepEmpty => {}
            }
        }
    }

    // 2. Clean remaining literal memberships, subtags and deleted-group filter references.
    for (_, content) in &mut sources {
        *content =
            clean_group_memberships(content, &removed_set, removed_subtag, &removed_groups)
                .map_err(conflict)?;
    }

    // 3. Apply direct-reference replacement or placeholder parking.
    if let Some(req) = &plan_req {
        let direct_action = req.direct_action.as_deref().unwrap_or("none");
        match direct_action {
            "replace" => {
                let target = req
                    .direct_replacement
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| invalid_req("缺少直接引用的替换出站"))?;
                if removed_set.contains(target) || removed_groups.contains(target) {
                    return Err(unprocessable("替换出站不能是待删除的节点或策略组"));
                }
                routing_handoff::retarget_outbounds_everywhere(
                    &removed_strings,
                    target,
                    &mut sources,
                    &mut doc,
                )
                .map_err(unprocessable)?;
            }
            "placeholder" => {
                // Any chain group whose dialer/landing directly or transitively depended on
                // a removed node cannot stay in config.dae without a proxy replacement;
                // park and clean every affected chain recursively.
                let direct_chains =
                    collect_dependent_chains_recursive(&config.groups, &[], &removed_set);
                for chain_name in direct_chains {
                    if removed_groups.insert(chain_name.clone()) {
                        if let Some(slot) = routing_handoff::capture_and_park_outbounds(
                            &chain_name,
                            "group",
                            source_provider_label,
                            std::slice::from_ref(&chain_name),
                            false,
                            &mut sources,
                            &mut doc,
                            &mut geodata_groups_to_park,
                        )
                        .map_err(conflict)?
                        {
                            handoff_slots.push(slot);
                        }
                        for (_, content) in &mut sources {
                            let (updated, _) =
                                routing_handoff::remove_group_declaration(content, &chain_name)
                                    .map_err(conflict)?;
                            *content = updated;
                        }
                    }
                }

                let slot_label = if removed_strings.len() == 1 {
                    removed_strings[0].clone()
                } else {
                    format!("{target_name} 节点直连引用")
                };
                if let Some(slot) = routing_handoff::capture_and_park_outbounds(
                    &slot_label,
                    "node",
                    source_provider_label,
                    &removed_strings,
                    false,
                    &mut sources,
                    &mut doc,
                    &mut geodata_groups_to_park,
                )
                .map_err(conflict)?
                {
                    handoff_slots.push(slot);
                }
            }
            "none" => {}
            other => {
                return Err(unprocessable(format!(
                    "不支持的 direct_action：`{other}`"
                )));
            }
        }

        // When 0 physical proxy nodes remain, any remaining chain group would fail
        // static validation; park its references and clean it automatically.
        if remaining_nodes.is_empty() {
            let remaining_chains: Vec<String> = sources
                .iter()
                .flat_map(|(_, text)| parse(text).groups)
                .filter(|g| g.dialer.is_some() && !removed_groups.contains(&g.name))
                .map(|g| g.name)
                .collect();
            for chain_name in remaining_chains {
                if removed_groups.insert(chain_name.clone()) {
                    if let Some(slot) = routing_handoff::capture_and_park_outbounds(
                        &chain_name,
                        "group",
                        source_provider_label,
                        std::slice::from_ref(&chain_name),
                        false,
                        &mut sources,
                        &mut doc,
                        &mut geodata_groups_to_park,
                    )
                    .map_err(conflict)?
                    {
                        handoff_slots.push(slot);
                    }
                    for (_, content) in &mut sources {
                        let (updated, _) =
                            routing_handoff::remove_group_declaration(content, &chain_name)
                                .map_err(conflict)?;
                        *content = updated;
                    }
                }
            }
        }
    }

    // Re-clean in case chain removal dropped nested group references.
    if !removed_groups.is_empty() {
        for (_, content) in &mut sources {
            *content =
                clean_group_memberships(content, &removed_set, removed_subtag, &removed_groups)
                    .map_err(conflict)?;
        }
    }

    for (_, content) in &sources {
        if content.len() > MAX_BYTES {
            return Err((413, "request_too_large", "修改后配置文件超过 max_bytes".into()));
        }
    }

    let resources_changed = doc != active_resources.document;
    let next_resources = if resources_changed {
        Arc::new(crate::rules_runtime::compile(doc).map_err(unprocessable)?)
    } else {
        active_resources.clone()
    };

    let mut geodata_retarget: Option<crate::geodata_updates::DownloadRetarget> = None;
    for gname in &geodata_groups_to_park {
        if let Some(change) = crate::geodata_updates::retarget_download_group(gname, Some("direct"))
            .map_err(unprocessable)?
        {
            geodata_retarget = Some(change);
        }
    }
    let old_geodata_bytes = if geodata_retarget.is_some() {
        match fs::read(data_dir().join(crate::geodata_updates::SETTINGS_FILE)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err((500, "source_write_failed", error.to_string())),
        }
    } else {
        None
    };

    let handoff_changed = !handoff_slots.is_empty();
    let next_handoff = if handoff_changed {
        Some(routing_handoff::merge_slots(
            &routing_handoff::current_doc(),
            handoff_slots,
        ))
    } else {
        None
    };
    let rendered_handoff = next_handoff
        .as_ref()
        .filter(|h| !h.slots.is_empty())
        .map(routing_handoff::render_doc)
        .transpose()
        .map_err(|e| (500, "handoff_persist_failed", e))?;
    let old_handoff_bytes = if rendered_handoff.is_some() {
        routing_handoff::read_disk_bytes().map_err(|e| (500, "handoff_persist_failed", e))?
    } else {
        None
    };

    let overlay: HashMap<String, String> = sources.iter().skip(1).cloned().collect();
    let inline_names = parse(&sources[0].1)
        .nodes
        .into_iter()
        .map(|node| node.name)
        .collect::<Vec<_>>();

    let mut accepted = None;
    let candidate_resources = next_resources.clone();
    let validate = |provider_nodes: Vec<Node>| {
        let next = crate::rules_runtime::with_candidate(candidate_resources.clone(), || {
            build_with_sources(sources[0].1.clone(), None, &provider_nodes, &overlay)
        });
        let errors = next
            .diagnostics
            .iter()
            .filter(|row| row.level == "error")
            .map(|row| row.message.clone())
            .collect::<Vec<_>>();
        if !errors.is_empty() {
            return Err(format!("删除会使出站或链路失效：{}", errors.join("；")));
        }
        let allowed = |name: &str| {
            name == "direct"
                || next.nodes.iter().any(|n| n.name == name)
                || next.groups.iter().any(|g| g.name == name)
        };
        for resolver in &candidate_resources.document.resolvers {
            if !allowed(&resolver.outbound) {
                return Err(format!(
                    "DNS 服务器 `{}` 引用的出站 `{}` 不存在",
                    resolver.name, resolver.outbound
                ));
            }
        }
        for provider in &candidate_resources.document.providers {
            if !allowed(&provider.outbound) {
                return Err(format!(
                    "规则集 `{}` 下载引用的出站 `{}` 不存在",
                    provider.name, provider.outbound
                ));
            }
        }
        accepted = Some(next);
        Ok(())
    };

    let changed_pairs: Vec<(&str, &str, &str)> = sources
        .iter()
        .zip(&originals)
        .filter(|(new, old)| new.1 != old.1)
        .map(|((path, new), (_, old))| (path.as_str(), old.as_str(), new.as_str()))
        .collect();

    let mut file_changes: Vec<crate::storage::FileChange<'_>> = changed_pairs
        .iter()
        .map(|(path, old, new)| crate::storage::FileChange {
            name: path,
            original: Some(old.as_bytes()),
            replacement: new.as_bytes(),
        })
        .collect();
    if let Some(geo) = &geodata_retarget {
        file_changes.push(crate::storage::FileChange {
            name: crate::geodata_updates::SETTINGS_FILE,
            original: old_geodata_bytes.as_deref(),
            replacement: geo.contents.as_bytes(),
        });
    }
    if let Some(handoff_json) = &rendered_handoff {
        file_changes.push(crate::storage::FileChange {
            name: routing_handoff::STORE_FILE,
            original: old_handoff_bytes.as_deref(),
            replacement: handoff_json.as_bytes(),
        });
    }

    // Validate runtime DNS settings before touching disk so a kernel rejection aborts cleanly.
    let old_dns = if resources_changed {
        Some(
            crate::dns_settings::effective()
                .map_err(|e| (422, "dns_settings_invalid", e))?,
        )
    } else {
        None
    };
    let new_dns = if resources_changed {
        Some(
            crate::dns_settings::effective_for(&next_resources)
                .map_err(|e| (422, "dns_settings_invalid", e))?,
        )
    } else {
        None
    };

    let removed = if whole_provider {
        crate::providers::remove_provider_checked(id, &nodes, &inline_names, validate, &file_changes)?
    } else {
        crate::providers::remove_node_checked(&nodes[0], &inline_names, validate, &file_changes)?
    };
    if removed == 0 {
        return Err(conflict("节点已删除，请刷新列表"));
    }

    let mut next = accepted.expect("validated deletion snapshot");
    if resources_changed {
        let old_processes = process_names_for(&config);
        let next_processes = process_names_for(&next);
        let sync_result = (|| -> Result<(), String> {
            if old_processes != next_processes {
                crate::compat::apply_process_names(next_processes.clone())
                    .map_err(|e| e.to_string())?;
            }
            if let Some(dns) = &new_dns {
                crate::compat::apply_dns_settings(dns).map_err(|e| e.to_string())?;
                crate::compat::flush_tun_dns().map_err(|e| e.to_string())?;
            }
            crate::rules_runtime::persist(&next_resources, None)
        })();
        if let Err(error) = sync_result {
            if let Some(dns) = &old_dns {
                let _ = crate::compat::apply_dns_settings(dns);
            }
            let _ = crate::compat::apply_process_names(old_processes);
            logs::warn(
                "engine::config",
                "Rules runtime sync reported an error after provider removal.",
                Some(logs::fields(&[("error", &error)])),
            );
        } else {
            crate::rules_runtime::install(next_resources);
        }
    }

    if let Some(geo) = geodata_retarget {
        geo.publish();
    }
    if let Some(handoff_doc) = next_handoff {
        routing_handoff::install_doc(handoff_doc);
    }

    next.modified = fs::metadata(config_path())
        .ok()
        .and_then(|meta| meta.modified().ok());
    let previous = config.generation.clone();
    let generation = next.generation.clone();
    let groups = config
        .groups
        .iter()
        .map(|group| group.name.clone())
        .collect::<Vec<_>>();
    for name in &names_to_remove {
        crate::control::forget_member(&groups, name);
    }
    publish(&mut config, next);
    drop(config);
    crate::events::generation_changed(&previous, &generation);
    if resources_changed || handoff_changed {
        crate::events::runtime_changed();
    }
    Ok(json!({
        "deleted": 1,
        "generation_id": generation,
        "handoff_saved": handoff_changed,
    })
    .to_string())
}

/// Recursively finds every chain group that directly or transitively depends
/// on any group in `seed_groups` or any node in `removed_nodes` (e.g. `C2 -> C1 -> G`).
fn collect_dependent_chains_recursive(
    groups: &[Group],
    seed_groups: &[&str],
    removed_nodes: &HashSet<&str>,
) -> Vec<String> {
    let mut affected: HashSet<String> = seed_groups.iter().map(|s| (*s).to_owned()).collect();
    let mut chains = Vec::new();
    let mut seen_chains = HashSet::new();
    loop {
        let mut changed = false;
        for g in groups {
            if g.dialer.is_none() || seen_chains.contains(&g.name) {
                continue;
            }
            let depends = g
                .dialer
                .as_deref()
                .is_some_and(|d| removed_nodes.contains(d) || affected.contains(d))
                || g.landing
                    .as_deref()
                    .is_some_and(|l| removed_nodes.contains(l) || affected.contains(l))
                || g.members
                    .iter()
                    .any(|m| removed_nodes.contains(m.as_str()) || affected.contains(m.as_str()));
            if depends {
                seen_chains.insert(g.name.clone());
                affected.insert(g.name.clone());
                chains.push(g.name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    chains
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_subtag_and_drops_redundant_empty_guard_when_other_filter_survives() {
        let text = "\
group {
  Multi {
    filter: subtag('subA', 'subB')
    policy: min_moving_avg
  }
  OrLines {
    filter: subtag('subA')
    filter: subtag('subB')
    policy: select
  }
  Single {
    filter: subtag('subA')
    policy: select
    default: 'NodeA'
  }
}
";
        let removed_nodes = HashSet::from(["NodeA"]);
        let cleaned =
            clean_group_memberships(text, &removed_nodes, Some("subA"), &HashSet::new()).unwrap();
        assert!(cleaned.contains("filter: subtag('subB')"));
        assert!(!cleaned.contains("subA"));
        assert!(!cleaned.contains("NodeA"));
        // Single had only one filter line, so it retains EMPTY_FILTER_GUARD rather than becoming unfiltered.
        assert_eq!(cleaned.matches(EMPTY_FILTER_GUARD).count(), 1);
    }

    #[test]
    fn retargets_compound_subtag_filter_preserving_region_terms() {
        let text = "\
group {
  HK {
    filter: subtag('subA') && name(keyword: 'HK')
    policy: min_moving_avg
  }
}
";
        let mut sources = vec![(SOURCE_PATH.to_owned(), text.to_owned())];
        let changed = try_retarget_group_subtag(&mut sources, "HK", "subA", "subB").unwrap();
        assert!(changed);
        assert!(sources[0]
            .1
            .contains("filter: subtag(subB) && name(keyword: 'HK')"));
    }

    #[test]
    fn collect_dependent_chains_recursive_finds_nested_multilevel_chains() {
        let mk_group = |name: &str, dialer: Option<&str>, landing: Option<&str>| Group {
            name: name.into(),
            policy: Policy::Fixed(0),
            default: None,
            final_outbound: None,
            dialer: dialer.map(str::to_owned),
            landing: landing.map(str::to_owned),
            members: Vec::new(),
        };
        let groups = vec![
            mk_group("BaseG", None, None),
            mk_group("Chain1", Some("BaseG"), Some("Exit1")),
            mk_group("Chain2", Some("Chain1"), Some("Exit2")),
            mk_group("Chain3", Some("Front3"), Some("Chain2")),
            mk_group("Unrelated", Some("FrontX"), Some("ExitX")),
        ];
        let found = collect_dependent_chains_recursive(&groups, &["BaseG"], &HashSet::new());
        assert_eq!(found, vec!["Chain1", "Chain2", "Chain3"]);
    }
}
