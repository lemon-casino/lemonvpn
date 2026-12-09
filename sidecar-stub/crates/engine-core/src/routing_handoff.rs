//! Persistent routing-split placeholder ("handoff") slots and atomic restoration.
//!
//! When the user deletes their last node source (or parks a referenced policy
//! group during source/group deletion), active routing rules, category bindings,
//! DNS resolvers and download outbounds are safely parked to `direct` so DNS and
//! web access never deadlock during the zero-node gap. Their exact targets are
//! persisted in `routing-handoff.json` and can be inherited in one atomic
//! transaction once a new policy group is created or selected.

use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) const STORE_FILE: &str = "routing-handoff.json";
pub(crate) const MODE_MARK: &str = "# doona: outbound mode";
const MAX_SLOTS: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct HandoffDocument {
    pub schema: u32,
    pub slots: Vec<HandoffSlot>,
}

impl Default for HandoffDocument {
    fn default() -> Self {
        Self {
            schema: 1,
            slots: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct HandoffSlot {
    pub id: String,
    pub original_name: String,
    /// `"group"` or `"node"`.
    pub original_kind: String,
    pub source_provider: Option<String>,
    pub created_at: u64,
    pub kept_empty_group: bool,
    /// `"rule"`, `"global"` or `"direct"`.
    pub previous_mode: String,
    pub had_global_mode: bool,
    pub had_routing_fallback: bool,
    pub fallback_source_path: Option<String>,
    pub routing_rules: Vec<ParkedRoutingRule>,
    pub resource_bindings: Vec<ParkedResourceRef>,
    pub dns_resolvers: Vec<ParkedResourceRef>,
    pub rule_providers: Vec<ParkedResourceRef>,
    pub had_geodata_download: bool,
    pub group_finals: Vec<ParkedGroupField>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ParkedRoutingRule {
    pub source_path: String,
    pub condition: String,
    pub occurrence: usize,
    pub expression: String,
    pub parked_outbound: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ParkedResourceRef {
    pub id: String,
    pub name: String,
    pub detail: String,
    pub parked_outbound: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ParkedGroupField {
    pub source_path: String,
    pub group_name: String,
    pub parked_outbound: String,
}

impl HandoffSlot {
    pub(crate) fn reference_count(&self) -> usize {
        usize::from(self.had_global_mode)
            + usize::from(self.had_routing_fallback)
            + self.routing_rules.len()
            + self.resource_bindings.len()
            + self.dns_resolvers.len()
            + self.rule_providers.len()
            + usize::from(self.had_geodata_download)
            + self.group_finals.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.reference_count() == 0 && !self.kept_empty_group
    }
}

static STORE: OnceLock<Mutex<HandoffDocument>> = OnceLock::new();

fn store_path() -> PathBuf {
    data_dir().join(STORE_FILE)
}

fn load_from_disk() -> HandoffDocument {
    let Ok(bytes) = fs::read(store_path()) else {
        return HandoffDocument::default();
    };
    if bytes.len() > 2 * 1024 * 1024 {
        return HandoffDocument::default();
    }
    serde_json::from_slice::<HandoffDocument>(&bytes)
        .ok()
        .filter(|doc| doc.schema == 1)
        .unwrap_or_default()
}

fn store() -> MutexGuard<'static, HandoffDocument> {
    STORE
        .get_or_init(|| Mutex::new(load_from_disk()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn current_doc() -> HandoffDocument {
    store().clone()
}

pub(crate) fn install_doc(mut doc: HandoffDocument) {
    doc.schema = 1;
    doc.slots.retain(|slot| !slot.is_empty());
    *store() = doc;
}

pub(crate) fn doc_revision(doc: &HandoffDocument) -> String {
    let bytes = serde_json::to_vec(doc).unwrap_or_default();
    sha256::hex(&bytes)
}

pub(crate) fn render_doc(doc: &HandoffDocument) -> Result<String, String> {
    let mut normalized = doc.clone();
    normalized.schema = 1;
    normalized.slots.retain(|slot| !slot.is_empty());
    serde_json::to_string_pretty(&normalized).map_err(|e| e.to_string())
}

pub(crate) fn read_disk_bytes() -> Result<Option<Vec<u8>>, String> {
    match fs::read(store_path()) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn persist_doc(doc: &HandoffDocument) -> Result<(), String> {
    let mut normalized = doc.clone();
    normalized.schema = 1;
    normalized.slots.retain(|slot| !slot.is_empty());
    let path = store_path();
    if normalized.slots.is_empty() {
        if let Err(error) = fs::remove_file(&path) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error.to_string());
            }
        }
    } else {
        let rendered = render_doc(&normalized)?;
        crate::storage::write_atomic(&path, rendered.as_bytes()).map_err(|e| e.to_string())?;
    }
    install_doc(normalized);
    Ok(())
}

pub(crate) fn merge_slots(existing: &HandoffDocument, added: Vec<HandoffSlot>) -> HandoffDocument {
    let mut next = existing.clone();
    next.schema = 1;
    for slot in added {
        if slot.is_empty() {
            continue;
        }
        // Replace an earlier empty-shell-only slot of the exact same name if re-parked,
        // otherwise append and cap at MAX_SLOTS.
        if let Some(pos) = next
            .slots
            .iter()
            .position(|old| old.original_name == slot.original_name && old.reference_count() == 0)
        {
            next.slots.remove(pos);
        }
        next.slots.push(slot);
    }
    if next.slots.len() > MAX_SLOTS {
        let drop_count = next.slots.len() - MAX_SLOTS;
        next.slots.drain(0..drop_count);
    }
    next
}

pub(crate) fn status_json() -> String {
    refresh();
    let config = current();
    let doc = current_doc();
    status_value(&doc, &config).to_string()
}

fn status_value(doc: &HandoffDocument, config: &Config) -> Value {
    let revision = doc_revision(doc);
    let total_items: usize = doc.slots.iter().map(HandoffSlot::reference_count).sum();
    let available_groups: Vec<Value> = config
        .groups
        .iter()
        .filter(|g| g.dialer.is_none() || !g.members.is_empty() || g.landing.is_some())
        .map(|g| {
            json!({
                "id": format!("group-{}", g.name),
                "name": g.name,
                "member_count": g.members.len(),
                "chain": g.dialer.is_some(),
            })
        })
        .collect();
    let slots: Vec<Value> = doc
        .slots
        .iter()
        .map(|slot| {
            let mut value = serde_json::to_value(slot).unwrap_or(Value::Null);
            if let Some(obj) = value.as_object_mut() {
                obj.insert("reference_count".into(), json!(slot.reference_count()));
                obj.insert(
                    "routing_count".into(),
                    json!(
                        slot.routing_rules.len()
                            + usize::from(slot.had_routing_fallback)
                            + slot.group_finals.len()
                    ),
                );
                obj.insert("binding_count".into(), json!(slot.resource_bindings.len()));
                obj.insert("resolver_count".into(), json!(slot.dns_resolvers.len()));
                obj.insert(
                    "download_count".into(),
                    json!(slot.rule_providers.len() + usize::from(slot.had_geodata_download)),
                );
            }
            value
        })
        .collect();
    json!({
        "revision": revision,
        "generation_id": config.generation,
        "has_pending": !doc.slots.is_empty(),
        "total_items": total_items,
        "available_node_count": config.nodes.len(),
        "available_groups": available_groups,
        "slots": slots,
    })
}

/// Format an outbound name for dae source files, matching doona's `quoteName`.
pub(crate) fn quote_dae_name(value: &str) -> String {
    static BARE: OnceLock<regex::Regex> = OnceLock::new();
    let bare = BARE
        .get_or_init(|| regex::Regex::new(r"^[\p{L}\p{M}\p{N}_.-]+$").expect("bare name regex"))
        .is_match(value);
    if bare {
        value.to_owned()
    } else if !value.contains('\'')
        && !value.contains(['\r', '\n'])
        && !value.ends_with('\\')
    {
        format!("'{value}'")
    } else {
        json::quoted(value)
    }
}

/// Split `condition -> outbound` at top-level (ignoring quotes and parentheses).
pub(crate) fn split_arrow(code: &str) -> Option<(&str, &str)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let bytes = code.as_bytes();
    let mut index = 0usize;
    while index < code.len() {
        let ch = code[index..].chars().next().unwrap();
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
        } else {
            match ch {
                '\'' | '"' => quote = Some(ch),
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                '-' if depth == 0 && bytes.get(index + 1) == Some(&b'>') => {
                    return Some((&code[..index], &code[index + 2..]));
                }
                _ => {}
            }
        }
        index += ch.len_utf8();
    }
    None
}

pub(crate) fn is_mode_comment(comment: &str) -> bool {
    comment.trim() == MODE_MARK
}

/// Reads the current outbound mode from the main source text, matching doona's `readMode`.
pub(crate) fn detect_outbound_mode(main_content: &str) -> (String, Option<String>) {
    let mut stack: Vec<Ctx> = Vec::new();
    for raw in main_content.lines() {
        let (code, comment) = memberships::uncomment(raw);
        let text = code.trim();
        if let Some(open) = text.strip_suffix('{') {
            let open = open.trim();
            let next = match (stack.last(), open) {
                (None, "routing") => Ctx::Routing,
                _ => Ctx::Ignored,
            };
            stack.push(next);
            continue;
        }
        if text == "}" {
            stack.pop();
            continue;
        }
        if stack.last() == Some(&Ctx::Routing) && is_mode_comment(comment) {
            if let Some((_, rhs)) = split_arrow(text) {
                if let Some(target) = outbound_name(rhs.trim()) {
                    if target == "direct" {
                        return ("direct".into(), None);
                    }
                    return ("global".into(), Some(target));
                }
            }
        }
    }
    ("rule".into(), None)
}

/// Rewrites the `# doona: outbound mode` line in `main_content`.
pub(crate) fn rewrite_outbound_mode(
    main_content: &str,
    mode: &str,
    target: Option<&str>,
) -> Result<String, String> {
    let mut lines: Vec<String> = Vec::new();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut routing_open_line: Option<usize> = None;
    let mut routing_indent = String::from("  ");

    for raw in main_content.lines() {
        let (code, comment) = memberships::uncomment(raw);
        let text = code.trim();
        if let Some(open) = text.strip_suffix('{') {
            let open = open.trim();
            let next = match (stack.last(), open) {
                (None, "routing") => Ctx::Routing,
                _ => Ctx::Ignored,
            };
            stack.push(next.clone());
            lines.push(raw.to_owned());
            if next == Ctx::Routing && routing_open_line.is_none() {
                routing_open_line = Some(lines.len());
            }
            continue;
        }
        if text == "}" {
            stack.pop();
            lines.push(raw.to_owned());
            continue;
        }
        if stack.last() == Some(&Ctx::Routing) {
            if !text.is_empty() {
                let lead = &raw[..raw.len() - raw.trim_start().len()];
                if !lead.is_empty() {
                    routing_indent = lead.to_owned();
                }
            }
            if is_mode_comment(comment) {
                continue;
            }
        }
        lines.push(raw.to_owned());
    }

    if mode != "rule" {
        let Some(insert_at) = routing_open_line else {
            return Err("主配置缺少 routing 块，无法切换出站模式".into());
        };
        let outbound = if mode == "direct" {
            "direct".to_owned()
        } else {
            let name = target
                .filter(|t| !t.trim().is_empty())
                .ok_or("全局模式需要指定有效的策略组或节点")?;
            quote_dae_name(name)
        };
        lines.insert(
            insert_at,
            format!("{routing_indent}l4proto(tcp, udp) -> {outbound} {MODE_MARK}"),
        );
    }

    let mut out = lines.join("\n");
    if main_content.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

/// Removes one group declaration block from `content`, keeping outer `group { ... }`.
pub(crate) fn remove_group_declaration(
    content: &str,
    group_name: &str,
) -> Result<(String, bool), String> {
    let parsed = parse(content);
    let matches: Vec<_> = parsed
        .groups
        .iter()
        .filter(|g| g.name == group_name)
        .collect();
    if matches.is_empty() {
        return Ok((content.to_owned(), false));
    }
    let mut lines = content.lines().map(str::to_owned).collect::<Vec<_>>();
    // Remove in reverse line order if declared multiple times.
    let mut ranges = Vec::new();
    for g in matches {
        let start = (g.line as usize).saturating_sub(1);
        let end = (start + 1..lines.len())
            .find(|idx| memberships::uncomment(&lines[*idx]).0.trim() == "}")
            .ok_or_else(|| format!("策略组 `{group_name}` 配置块不完整"))?;
        ranges.push((start, end));
    }
    for (start, end) in ranges.into_iter().rev() {
        lines.drain(start..=end);
    }
    let mut out = lines.join("\n");
    if content.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    Ok((out, true))
}

fn timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn new_slot_id(name: &str) -> String {
    let seed = format!("{name}:{:?}:{}", SystemTime::now(), std::process::id());
    format!("slot-{}", &sha256::hex(seed.as_bytes())[..16])
}

/// Parks all references to `targets` across `.dae` sources, `rules_runtime` and
/// `geodata_updates` to `"direct"`, returning a `HandoffSlot` when any reference
/// (or an explicit `kept_empty_group`) was captured.
#[allow(clippy::too_many_arguments)]
pub(crate) fn capture_and_park_outbounds(
    slot_name: &str,
    original_kind: &str,
    source_provider: Option<&str>,
    targets: &[String],
    kept_empty_group: bool,
    sources: &mut [(String, String)],
    doc: &mut crate::rules_runtime::model::Document,
    geodata_groups_to_park: &mut Vec<String>,
) -> Result<Option<HandoffSlot>, String> {
    if targets.is_empty() {
        return Ok(None);
    }
    let target_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
    let (previous_mode, mode_target) = sources
        .first()
        .map(|(_, content)| detect_outbound_mode(content))
        .unwrap_or_else(|| ("rule".into(), None));

    let mut slot = HandoffSlot {
        id: new_slot_id(slot_name),
        original_name: slot_name.to_owned(),
        original_kind: original_kind.to_owned(),
        source_provider: source_provider.map(str::to_owned),
        created_at: timestamp_now(),
        kept_empty_group,
        previous_mode,
        had_global_mode: false,
        had_routing_fallback: false,
        fallback_source_path: None,
        routing_rules: Vec::new(),
        resource_bindings: Vec::new(),
        dns_resolvers: Vec::new(),
        rule_providers: Vec::new(),
        had_geodata_download: false,
        group_finals: Vec::new(),
    };

    if mode_target
        .as_deref()
        .is_some_and(|target| target_set.contains(target))
    {
        slot.had_global_mode = true;
        if let Some((_, main_content)) = sources.first_mut() {
            *main_content = rewrite_outbound_mode(main_content, "rule", None)?;
        }
    }

    for (path, content) in sources.iter_mut() {
        let mut out_lines: Vec<String> = Vec::new();
        let mut stack: Vec<Ctx> = Vec::new();
        let mut condition_occurrences: HashMap<String, usize> = HashMap::new();
        let mut changed = false;

        for raw in content.lines() {
            let (code, comment) = memberships::uncomment(raw);
            let trimmed = code.trim();
            let indent = &raw[..raw.len() - raw.trim_start().len()];
            let comment_suffix = if comment.is_empty() {
                String::new()
            } else {
                format!(" {}", comment.trim_start())
            };

            if let Some(open) = trimmed.strip_suffix('{') {
                let open = open.trim();
                let next = match (stack.last(), open) {
                    (None, "group") => Ctx::GroupRoot,
                    (None, "routing") => Ctx::Routing,
                    (Some(Ctx::GroupRoot), name) if !name.is_empty() => Ctx::Group(unquote(name)),
                    _ => Ctx::Ignored,
                };
                stack.push(next);
                out_lines.push(raw.to_owned());
                continue;
            }
            if trimmed == "}" {
                stack.pop();
                out_lines.push(raw.to_owned());
                continue;
            }

            match stack.last() {
                Some(Ctx::Routing) => {
                    if is_mode_comment(comment) {
                        out_lines.push(raw.to_owned());
                        continue;
                    }
                    if let Some(rest) = trimmed.strip_prefix("fallback:") {
                        if let Some(out) = outbound_name(rest.trim()) {
                            if target_set.contains(out.as_str()) {
                                slot.had_routing_fallback = true;
                                slot.fallback_source_path = Some(path.clone());
                                out_lines.push(format!("{indent}fallback: direct{comment_suffix}"));
                                changed = true;
                                continue;
                            }
                        }
                        out_lines.push(raw.to_owned());
                        continue;
                    }
                    if let Some((cond_raw, rhs_raw)) = split_arrow(trimmed) {
                        let cond_key = cond_raw.trim().to_owned();
                        let occ = {
                            let entry = condition_occurrences.entry(cond_key.clone()).or_insert(0);
                            let current_occ = *entry;
                            *entry += 1;
                            current_occ
                        };
                        if let Some(out) = outbound_name(rhs_raw.trim()) {
                            if target_set.contains(out.as_str()) {
                                slot.routing_rules.push(ParkedRoutingRule {
                                    source_path: path.clone(),
                                    condition: cond_key.clone(),
                                    occurrence: occ,
                                    expression: format!("{cond_key} -> {out}"),
                                    parked_outbound: "direct".into(),
                                });
                                out_lines.push(format!(
                                    "{indent}{cond_key} -> direct{comment_suffix}"
                                ));
                                changed = true;
                                continue;
                            }
                        }
                    }
                    out_lines.push(raw.to_owned());
                }
                Some(Ctx::Group(gname)) if !target_set.contains(gname.as_str()) => {
                    if let Some((key, val)) = trimmed.split_once(':') {
                        let key = key.trim();
                        let val_name = unquote(val.trim());
                        if key == "final" && target_set.contains(val_name.as_str()) {
                            slot.group_finals.push(ParkedGroupField {
                                source_path: path.clone(),
                                group_name: gname.clone(),
                                parked_outbound: "direct".into(),
                            });
                            out_lines.push(format!("{indent}final: direct{comment_suffix}"));
                            changed = true;
                            continue;
                        }
                        if key == "default" && target_set.contains(val_name.as_str()) {
                            if !comment.is_empty() {
                                out_lines.push(format!("{indent}{}", comment.trim_start()));
                            }
                            changed = true;
                            continue;
                        }
                    }
                    out_lines.push(raw.to_owned());
                }
                _ => out_lines.push(raw.to_owned()),
            }
        }

        if changed {
            let mut next = out_lines.join("\n");
            if content.ends_with('\n') {
                next.push('\n');
            }
            *content = next;
        }
    }

    for binding in &mut doc.bindings {
        if target_set.contains(binding.outbound.as_str()) {
            slot.resource_bindings.push(ParkedResourceRef {
                id: binding.id.clone(),
                name: binding.name.clone(),
                detail: binding.condition.clone(),
                parked_outbound: "direct".into(),
            });
            binding.outbound = "direct".into();
        }
    }
    for resolver in &mut doc.resolvers {
        if target_set.contains(resolver.outbound.as_str()) {
            slot.dns_resolvers.push(ParkedResourceRef {
                id: resolver.id.clone(),
                name: resolver.name.clone(),
                detail: resolver.url.clone(),
                parked_outbound: "direct".into(),
            });
            resolver.outbound = "direct".into();
        }
    }
    for provider in &mut doc.providers {
        if target_set.contains(provider.outbound.as_str()) {
            slot.rule_providers.push(ParkedResourceRef {
                id: provider.id.clone(),
                name: provider.name.clone(),
                detail: provider.url.clone(),
                parked_outbound: "direct".into(),
            });
            provider.outbound = "direct".into();
        }
    }

    for target in targets {
        if crate::geodata_updates::uses_download_group(target) {
            slot.had_geodata_download = true;
            if !geodata_groups_to_park.contains(target) {
                geodata_groups_to_park.push(target.clone());
            }
        }
    }

    if slot.is_empty() {
        Ok(None)
    } else {
        Ok(Some(slot))
    }
}

/// Retargets direct outbound references across `.dae` sources and `rules_runtime`
/// from any name in `targets` to `replacement`.
pub(crate) fn retarget_outbounds_everywhere(
    targets: &[String],
    replacement: &str,
    sources: &mut [(String, String)],
    doc: &mut crate::rules_runtime::model::Document,
) -> Result<usize, String> {
    if targets.is_empty() {
        return Ok(0);
    }
    let target_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
    let quoted_replacement = quote_dae_name(replacement);
    let mut count = 0usize;

    for (_, content) in sources.iter_mut() {
        let mut out_lines: Vec<String> = Vec::new();
        let mut stack: Vec<Ctx> = Vec::new();
        let mut changed = false;

        for raw in content.lines() {
            let (code, comment) = memberships::uncomment(raw);
            let trimmed = code.trim();
            let indent = &raw[..raw.len() - raw.trim_start().len()];
            let comment_suffix = if comment.is_empty() {
                String::new()
            } else {
                format!(" {}", comment.trim_start())
            };

            if let Some(open) = trimmed.strip_suffix('{') {
                let open = open.trim();
                let next = match (stack.last(), open) {
                    (None, "group") => Ctx::GroupRoot,
                    (None, "routing") => Ctx::Routing,
                    (Some(Ctx::GroupRoot), name) if !name.is_empty() => Ctx::Group(unquote(name)),
                    _ => Ctx::Ignored,
                };
                stack.push(next);
                out_lines.push(raw.to_owned());
                continue;
            }
            if trimmed == "}" {
                stack.pop();
                out_lines.push(raw.to_owned());
                continue;
            }

            match stack.last() {
                Some(Ctx::Routing) => {
                    if let Some(rest) = trimmed.strip_prefix("fallback:") {
                        if let Some(out) = outbound_name(rest.trim()) {
                            if target_set.contains(out.as_str()) {
                                out_lines.push(format!(
                                    "{indent}fallback: {quoted_replacement}{comment_suffix}"
                                ));
                                changed = true;
                                count += 1;
                                continue;
                            }
                        }
                        out_lines.push(raw.to_owned());
                        continue;
                    }
                    if let Some((cond_raw, rhs_raw)) = split_arrow(trimmed) {
                        if let Some(out) = outbound_name(rhs_raw.trim()) {
                            if target_set.contains(out.as_str()) {
                                if is_mode_comment(comment) && replacement == "block" {
                                    return Err("全局出站不能替换为阻断 (block)".into());
                                }
                                let cond_trimmed = cond_raw.trim();
                                out_lines.push(format!(
                                    "{indent}{cond_trimmed} -> {quoted_replacement}{comment_suffix}"
                                ));
                                changed = true;
                                count += 1;
                                continue;
                            }
                        }
                    }
                    out_lines.push(raw.to_owned());
                }
                Some(Ctx::Group(gname)) if !target_set.contains(gname.as_str()) => {
                    if let Some((key, val)) = trimmed.split_once(':') {
                        let key = key.trim();
                        let val_name = unquote(val.trim());
                        if matches!(key, "final" | "dialer" | "landing")
                            && target_set.contains(val_name.as_str())
                        {
                            if matches!(key, "dialer" | "landing")
                                && matches!(replacement, "direct" | "block")
                            {
                                return Err(format!(
                                    "链式出站 `{gname}` 的前置或落地必须替换为策略组或代理节点"
                                ));
                            }
                            out_lines.push(format!(
                                "{indent}{key}: {quoted_replacement}{comment_suffix}"
                            ));
                            changed = true;
                            count += 1;
                            continue;
                        }
                        if key == "default" && target_set.contains(val_name.as_str()) {
                            if !comment.is_empty() {
                                out_lines.push(format!("{indent}{}", comment.trim_start()));
                            }
                            changed = true;
                            continue;
                        }
                    }
                    out_lines.push(raw.to_owned());
                }
                _ => out_lines.push(raw.to_owned()),
            }
        }

        if changed {
            let mut next = out_lines.join("\n");
            if content.ends_with('\n') {
                next.push('\n');
            }
            *content = next;
        }
    }

    for binding in &mut doc.bindings {
        if target_set.contains(binding.outbound.as_str()) {
            binding.outbound = replacement.to_owned();
            count += 1;
        }
    }
    for resolver in &mut doc.resolvers {
        if target_set.contains(resolver.outbound.as_str()) {
            if replacement == "block" {
                return Err(format!("DNS 服务器 `{}` 不能使用阻断出站", resolver.name));
            }
            resolver.outbound = replacement.to_owned();
            count += 1;
        }
    }
    for provider in &mut doc.providers {
        if target_set.contains(provider.outbound.as_str()) {
            if replacement == "block" {
                return Err(format!("规则集 `{}` 下载不能使用阻断出站", provider.name));
            }
            provider.outbound = replacement.to_owned();
            count += 1;
        }
    }

    Ok(count)
}

/// Dismisses all pending placeholder slots or a single `slot_id`.
pub(crate) fn dismiss(body: &str) -> Result<String, SourceWriteError> {
    let _serial = crate::rules_runtime::APPLY
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let req: Value = if body.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(body)
            .map_err(|_| write_error(400, "invalid_request", "请求须为 JSON 对象"))?
    };
    let object = req
        .as_object()
        .ok_or_else(|| write_error(400, "invalid_request", "请求须为 JSON 对象"))?;
    if object
        .keys()
        .any(|k| !matches!(k.as_str(), "revision" | "slot_id"))
    {
        return Err(write_error(422, "unsupported_value", "包含未知字段"));
    }
    let mut doc = current_doc();
    if let Some(expected) = object.get("revision").and_then(Value::as_str) {
        if expected != doc_revision(&doc) {
            return Err(write_error(
                409,
                "state_conflict",
                "分流占位状态已更新，请刷新后重试",
            ));
        }
    }
    if let Some(slot_id) = object.get("slot_id").and_then(Value::as_str) {
        doc.slots.retain(|slot| slot.id != slot_id);
    } else {
        doc.slots.clear();
    }
    persist_doc(&doc).map_err(|e| write_error(500, "handoff_persist_failed", e))?;
    crate::events::runtime_changed();
    Ok(status_json())
}

/// Applies selected placeholder slots/categories to `target_group` in one atomic
/// transaction, restoring routing rules, bindings, DNS resolvers, downloads and
/// ensuring Rule Mode (or restoring Global Mode) as requested.
pub(crate) fn apply_handoff(body: &str) -> Result<String, SourceWriteError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ApplyRequest {
        revision: String,
        #[serde(default)]
        generation_id: Option<String>,
        target_group: String,
        #[serde(default)]
        slot_ids: Option<Vec<String>>,
        #[serde(default)]
        categories: Option<Vec<String>>,
        #[serde(default = "default_mode_action")]
        mode_action: String,
        #[serde(default = "default_true")]
        cleanup_empty_groups: bool,
    }
    fn default_mode_action() -> String {
        "ensure_rule".into()
    }
    fn default_true() -> bool {
        true
    }

    let req: ApplyRequest = serde_json::from_str(body)
        .map_err(|e| write_error(400, "invalid_request", format!("请求格式无效：{e}")))?;
    if !matches!(
        req.mode_action.as_str(),
        "ensure_rule" | "restore_global" | "keep_current"
    ) {
        return Err(write_error(422, "unsupported_value", "无效的出站模式操作"));
    }

    let _geodata = crate::geodata_updates::WRITE
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _serial = crate::rules_runtime::APPLY
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    refresh();

    let handoff = current_doc();
    if handoff.slots.is_empty() {
        return Err(write_error(409, "state_conflict", "当前没有待恢复的分流占位"));
    }
    if req.revision != doc_revision(&handoff) {
        return Err(write_error(
            409,
            "state_conflict",
            "分流占位状态已更新，请重新打开后再试",
        ));
    }

    let config = current();
    if let Some(expected_gen) = req.generation_id.as_deref() {
        if expected_gen != config.generation {
            return Err(write_error(
                409,
                "state_conflict",
                "配置或订阅已更新，请刷新后再应用继承",
            ));
        }
    }

    let target = req.target_group.trim();
    let Some(target_group_obj) = config.groups.iter().find(|g| g.name == target) else {
        return Err(write_error(
            404,
            "resource_not_found",
            format!("目标策略组 `{target}` 不存在"),
        ));
    };
    if target_group_obj.dialer.is_none() && target_group_obj.members.is_empty() {
        return Err(write_error(
            422,
            "empty_target_group",
            format!("策略组 `{target}` 当前没有匹配任何节点，请先为策略组选择节点后再继承分流"),
        ));
    }

    let selected_slots: HashSet<String> = match &req.slot_ids {
        Some(ids) => ids.iter().cloned().collect(),
        None => handoff.slots.iter().map(|s| s.id.clone()).collect(),
    };
    if selected_slots.is_empty()
        || !handoff
            .slots
            .iter()
            .any(|slot| selected_slots.contains(&slot.id))
    {
        return Err(write_error(
            400,
            "invalid_request",
            "请至少选择一个要继承的分流占位项",
        ));
    }

    let cat_enabled = |name: &str| -> bool {
        req.categories
            .as_ref()
            .map_or(true, |cats| cats.iter().any(|c| c == name))
    };
    let do_routing = cat_enabled("routing");
    let do_bindings = cat_enabled("bindings");
    let do_resolvers = cat_enabled("resolvers");
    let do_downloads = cat_enabled("downloads");

    let mut originals = vec![(SOURCE_PATH.to_owned(), config.content.clone())];
    originals.extend(config.include_contents.iter().cloned());
    for (path, text) in &originals {
        if fs::read_to_string(data_dir().join(path)).ok().as_deref() != Some(text) {
            return Err(write_error(
                409,
                "state_conflict",
                "配置文件已被外部修改，请先重载后再应用继承",
            ));
        }
    }

    let mut sources = originals.clone();
    let mut doc = crate::rules_runtime::current().document.clone();
    let mut next_handoff = handoff.clone();
    let mut restored_count = 0usize;
    let mut skipped_count = 0usize;
    let mut restore_geodata = false;
    let mut obsolete_empty_groups: Vec<String> = Vec::new();
    let quoted_target = quote_dae_name(target);

    for slot in &mut next_handoff.slots {
        if !selected_slots.contains(&slot.id) {
            continue;
        }

        if do_routing {
            if slot.had_routing_fallback {
                let fb_path = slot
                    .fallback_source_path
                    .clone()
                    .unwrap_or_else(|| SOURCE_PATH.to_owned());
                if let Some((_, content)) = sources.iter_mut().find(|(p, _)| p == &fb_path) {
                    let (updated, did_restore) =
                        restore_fallback_in_source(content, "direct", &quoted_target);
                    if did_restore {
                        *content = updated;
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
                slot.had_routing_fallback = false;
                slot.fallback_source_path = None;
            }

            for parked in std::mem::take(&mut slot.routing_rules) {
                if let Some((_, content)) =
                    sources.iter_mut().find(|(p, _)| p == &parked.source_path)
                {
                    let (updated, did_restore) = restore_rule_in_source(
                        content,
                        &parked.condition,
                        parked.occurrence,
                        &parked.parked_outbound,
                        &quoted_target,
                    );
                    if did_restore {
                        *content = updated;
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
            }

            for gf in std::mem::take(&mut slot.group_finals) {
                if gf.group_name == target {
                    continue;
                }
                if let Some((_, content)) = sources.iter_mut().find(|(p, _)| p == &gf.source_path) {
                    let (updated, did_restore) = restore_group_final_in_source(
                        content,
                        &gf.group_name,
                        &gf.parked_outbound,
                        &quoted_target,
                    );
                    if did_restore {
                        *content = updated;
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
            }
        }

        if do_bindings {
            for item in std::mem::take(&mut slot.resource_bindings) {
                if let Some(binding) = doc.bindings.iter_mut().find(|b| b.id == item.id) {
                    if binding.outbound == item.parked_outbound
                        || binding.outbound == slot.original_name
                    {
                        binding.outbound = target.to_owned();
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
            }
        }

        if do_resolvers {
            for item in std::mem::take(&mut slot.dns_resolvers) {
                if let Some(resolver) = doc.resolvers.iter_mut().find(|r| r.id == item.id) {
                    if resolver.outbound == item.parked_outbound
                        || resolver.outbound == slot.original_name
                    {
                        resolver.outbound = target.to_owned();
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
            }
        }

        if do_downloads {
            for item in std::mem::take(&mut slot.rule_providers) {
                if let Some(provider) = doc.providers.iter_mut().find(|p| p.id == item.id) {
                    if provider.outbound == item.parked_outbound
                        || provider.outbound == slot.original_name
                    {
                        provider.outbound = target.to_owned();
                        restored_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                } else {
                    skipped_count += 1;
                }
            }
            if slot.had_geodata_download {
                restore_geodata = true;
                slot.had_geodata_download = false;
            }
        }

        // Clear global mode flag once mode_action is processed with this inheritance.
        if req.mode_action != "keep_current" {
            if slot.had_global_mode && restored_count == 0 && req.mode_action == "restore_global" {
                restored_count += 1;
            }
            slot.had_global_mode = false;
        }

        // If the slot is now completely drained and had kept an empty placeholder group
        // with a different name, clean it up when requested and still empty/unreferenced.
        if slot.reference_count() == 0 && slot.kept_empty_group {
            if req.cleanup_empty_groups && slot.original_name != target {
                obsolete_empty_groups.push(slot.original_name.clone());
            }
            slot.kept_empty_group = false;
        }
    }

    next_handoff.slots.retain(|slot| !slot.is_empty());

    // Ensure Rule Mode or restore Global Mode on the main source.
    match req.mode_action.as_str() {
        "ensure_rule" => {
            sources[0].1 = rewrite_outbound_mode(&sources[0].1, "rule", None)
                .map_err(|e| write_error(422, "invalid_config", e))?;
        }
        "restore_global" => {
            sources[0].1 = rewrite_outbound_mode(&sources[0].1, "global", Some(target))
                .map_err(|e| write_error(422, "invalid_config", e))?;
        }
        _ => {}
    }

    // Remove obsolete empty placeholder groups only if they really have 0 members
    // and are not referenced anywhere in the candidate configuration.
    for old_group in obsolete_empty_groups {
        let is_empty_in_current = config
            .groups
            .iter()
            .any(|g| g.name == old_group && g.members.is_empty() && g.dialer.is_none());
        if !is_empty_in_current {
            continue;
        }
        let mut trial = sources.clone();
        let mut removed_any = false;
        for (_, text) in &mut trial {
            if let Ok((next_text, true)) = remove_group_declaration(text, &old_group) {
                *text = next_text;
                removed_any = true;
            }
        }
        if removed_any {
            let trial_overlay: HashMap<_, _> = trial.iter().skip(1).cloned().collect();
            let inline_names: Vec<_> = parse(&trial[0].1).nodes.into_iter().map(|n| n.name).collect();
            let check = build_with_sources(
                trial[0].1.clone(),
                None,
                &crate::providers::nodes(&inline_names),
                &trial_overlay,
            );
            let doc_refs = doc
                .bindings
                .iter()
                .any(|b| b.outbound == old_group)
                || doc.resolvers.iter().any(|r| r.outbound == old_group)
                || doc.providers.iter().any(|p| p.outbound == old_group);
            if !doc_refs && !check.diagnostics.iter().any(|d| d.level == "error") {
                sources = trial;
            }
        }
    }

    let snapshot = Arc::new(
        crate::rules_runtime::compile(doc)
            .map_err(|e| write_error(422, "invalid_rules_document", e))?,
    );
    let geodata = if restore_geodata {
        match crate::geodata_updates::restore_parked_download_group(target)
            .map_err(|e| write_error(422, "resource_reference", e))?
        {
            Some(change) => {
                restored_count += 1;
                Some(change)
            }
            None => {
                skipped_count += 1;
                None
            }
        }
    } else {
        None
    };

    let changed_sources: HashMap<String, String> = sources
        .into_iter()
        .zip(&originals)
        .filter(|(new, old)| new.1 != old.1)
        .map(|(new, _)| new)
        .collect();
    let expected_gen = config.generation.clone();
    drop(config);

    let generation = apply_resources_impl(
        snapshot,
        &changed_sources,
        Some(&expected_gen),
        geodata.as_ref().map(|g| g.contents.as_str()),
        false,
        || persist_doc(&next_handoff),
    )
    .map_err(|e| write_error(422, "handoff_apply_failed", e))?;

    if let Some(geodata) = geodata {
        geodata.publish();
    }

    let updated_config = current();
    let (effective_mode, _) = detect_outbound_mode(&updated_config.content);
    Ok(json!({
        "generation_id": generation,
        "restored_count": restored_count,
        "skipped_count": skipped_count,
        "mode": effective_mode,
        "target_group": target,
        "handoff": status_value(&current_doc(), &updated_config),
    })
    .to_string())
}

fn restore_fallback_in_source(
    content: &str,
    expected_parked: &str,
    quoted_target: &str,
) -> (String, bool) {
    let mut out_lines = Vec::new();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut restored = false;

    for raw in content.lines() {
        let (code, comment) = memberships::uncomment(raw);
        let trimmed = code.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];
        let comment_suffix = if comment.is_empty() {
            String::new()
        } else {
            format!(" {}", comment.trim_start())
        };

        if let Some(open) = trimmed.strip_suffix('{') {
            let next = match (stack.last(), open.trim()) {
                (None, "routing") => Ctx::Routing,
                _ => Ctx::Ignored,
            };
            stack.push(next);
            out_lines.push(raw.to_owned());
            continue;
        }
        if trimmed == "}" {
            stack.pop();
            out_lines.push(raw.to_owned());
            continue;
        }
        if stack.last() == Some(&Ctx::Routing) {
            if let Some(rest) = trimmed.strip_prefix("fallback:") {
                if !restored && outbound_name(rest.trim()).as_deref() == Some(expected_parked) {
                    out_lines.push(format!("{indent}fallback: {quoted_target}{comment_suffix}"));
                    restored = true;
                    continue;
                }
            }
        }
        out_lines.push(raw.to_owned());
    }

    if !restored {
        return (content.to_owned(), false);
    }
    let mut out = out_lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    (out, true)
}

fn restore_rule_in_source(
    content: &str,
    expected_condition: &str,
    expected_occurrence: usize,
    expected_parked: &str,
    quoted_target: &str,
) -> (String, bool) {
    let mut out_lines = Vec::new();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut occurrences = 0usize;
    let mut restored = false;

    for raw in content.lines() {
        let (code, comment) = memberships::uncomment(raw);
        let trimmed = code.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];
        let comment_suffix = if comment.is_empty() {
            String::new()
        } else {
            format!(" {}", comment.trim_start())
        };

        if let Some(open) = trimmed.strip_suffix('{') {
            let next = match (stack.last(), open.trim()) {
                (None, "routing") => Ctx::Routing,
                _ => Ctx::Ignored,
            };
            stack.push(next);
            out_lines.push(raw.to_owned());
            continue;
        }
        if trimmed == "}" {
            stack.pop();
            out_lines.push(raw.to_owned());
            continue;
        }
        if stack.last() == Some(&Ctx::Routing) && !is_mode_comment(comment) {
            if let Some((cond_raw, rhs_raw)) = split_arrow(trimmed) {
                let cond_trimmed = cond_raw.trim();
                if cond_trimmed == expected_condition {
                    let current_occ = occurrences;
                    occurrences += 1;
                    if !restored
                        && current_occ == expected_occurrence
                        && outbound_name(rhs_raw.trim()).as_deref() == Some(expected_parked)
                    {
                        out_lines.push(format!(
                            "{indent}{cond_trimmed} -> {quoted_target}{comment_suffix}"
                        ));
                        restored = true;
                        continue;
                    }
                }
            }
        }
        out_lines.push(raw.to_owned());
    }

    if !restored {
        return (content.to_owned(), false);
    }
    let mut out = out_lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    (out, true)
}

fn restore_group_final_in_source(
    content: &str,
    group_name: &str,
    expected_parked: &str,
    quoted_target: &str,
) -> (String, bool) {
    let mut out_lines = Vec::new();
    let mut stack: Vec<Ctx> = Vec::new();
    let mut restored = false;

    for raw in content.lines() {
        let (code, comment) = memberships::uncomment(raw);
        let trimmed = code.trim();
        let indent = &raw[..raw.len() - raw.trim_start().len()];
        let comment_suffix = if comment.is_empty() {
            String::new()
        } else {
            format!(" {}", comment.trim_start())
        };

        if let Some(open) = trimmed.strip_suffix('{') {
            let open = open.trim();
            let next = match (stack.last(), open) {
                (None, "group") => Ctx::GroupRoot,
                (Some(Ctx::GroupRoot), name) if !name.is_empty() => Ctx::Group(unquote(name)),
                _ => Ctx::Ignored,
            };
            stack.push(next);
            out_lines.push(raw.to_owned());
            continue;
        }
        if trimmed == "}" {
            stack.pop();
            out_lines.push(raw.to_owned());
            continue;
        }
        if let Some(Ctx::Group(current_group)) = stack.last() {
            if current_group == group_name {
                if let Some((key, val)) = trimmed.split_once(':') {
                    if !restored && key.trim() == "final" && unquote(val.trim()) == expected_parked {
                        out_lines.push(format!("{indent}final: {quoted_target}{comment_suffix}"));
                        restored = true;
                        continue;
                    }
                }
            }
        }
        out_lines.push(raw.to_owned());
    }

    if !restored {
        return (content.to_owned(), false);
    }
    let mut out = out_lines.join("\n");
    if content.ends_with('\n') {
        out.push('\n');
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_seed_places_groups_before_nodes() {
        let source = "\
node {
  n1: 'socks5://127.0.0.1:1080'
}
group {
  Proxy {
    filter: name('n1')
    policy: select
  }
}
routing {
  fallback: direct
}
";
        let built = build_with_providers(source.to_owned(), None, &[]);
        let seed = outbound_seed_for(&built);
        assert_eq!(
            seed,
            vec![
                ("direct".to_owned(), "builtin"),
                ("block".to_owned(), "builtin"),
                ("Proxy".to_owned(), "group"),
                ("n1".to_owned(), "node"),
            ]
        );
    }

    #[test]
    fn parks_and_restores_rules_even_after_group_block_removed_and_preserves_manual_edits() {
        let initial = "\
group {
  OldGroup {
    filter: subtag('sub1')
    policy: min_moving_avg
  }
}
routing {
  l4proto(tcp, udp) -> OldGroup # doona: outbound mode
  domain(full: localhost) -> direct
  domain(geosite: cn) -> direct
  domain(geosite: 'geolocation-!cn') -> OldGroup # proxy split
  ip(cidr: 1.1.1.0/24) -> OldGroup
  fallback: OldGroup
}
";
        let mut sources = vec![(SOURCE_PATH.to_owned(), initial.to_owned())];
        let mut doc = crate::rules_runtime::model::Document::default();
        doc.bindings.push(crate::rules_runtime::model::Binding {
            id: "b_foreign".into(),
            name: "代理域名解析".into(),
            enabled: true,
            condition: "domain(regex: \".*\")".into(),
            outbound: "OldGroup".into(),
        });
        doc.resolvers.push(crate::rules_runtime::model::Resolver {
            id: "r_foreign".into(),
            name: "代理域名解析".into(),
            url: "https://cloudflare-dns.com/dns-query".into(),
            outbound: "OldGroup".into(),
            ..Default::default()
        });
        let mut geo = Vec::new();
        let slot = capture_and_park_outbounds(
            "OldGroup",
            "group",
            Some("sub1"),
            &["OldGroup".to_owned()],
            false,
            &mut sources,
            &mut doc,
            &mut geo,
        )
        .unwrap()
        .expect("slot should capture references");

        assert!(slot.had_global_mode);
        assert!(slot.had_routing_fallback);
        assert_eq!(slot.routing_rules.len(), 2);
        assert_eq!(slot.resource_bindings.len(), 1);
        assert_eq!(slot.dns_resolvers.len(), 1);
        assert_eq!(doc.bindings[0].outbound, "direct");
        assert_eq!(doc.resolvers[0].outbound, "direct");
        assert_eq!(detect_outbound_mode(&sources[0].1), ("rule".into(), None));

        // Remove OldGroup declaration above routing (shifting all routing line numbers up!).
        let (without_group, removed) = remove_group_declaration(&sources[0].1, "OldGroup").unwrap();
        assert!(removed);
        sources[0].1 = without_group;

        // User manually changes the second rule to `block` during the zero-node gap.
        sources[0].1 = sources[0]
            .1
            .replace("ip(cidr: 1.1.1.0/24) -> direct", "ip(cidr: 1.1.1.0/24) -> block");

        // Restore first rule + fallback to `'香港自动'` without clobbering the user's `block` edit!
        let quoted_new = quote_dae_name("香港自动");
        let (s1, r_fb) = restore_fallback_in_source(&sources[0].1, "direct", &quoted_new);
        assert!(r_fb);
        let (s2, r_r0) = restore_rule_in_source(
            &s1,
            &slot.routing_rules[0].condition,
            slot.routing_rules[0].occurrence,
            "direct",
            &quoted_new,
        );
        assert!(r_r0);
        let (s3, r_r1) = restore_rule_in_source(
            &s2,
            &slot.routing_rules[1].condition,
            slot.routing_rules[1].occurrence,
            "direct",
            &quoted_new,
        );
        assert!(!r_r1, "manually edited rule must not be overwritten");
        assert!(s3.contains("domain(geosite: 'geolocation-!cn') -> 香港自动 # proxy split"));
        assert!(s3.contains("ip(cidr: 1.1.1.0/24) -> block"));
        assert!(s3.contains("fallback: 香港自动"));
    }
}
