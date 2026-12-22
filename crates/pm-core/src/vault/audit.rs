use super::*;

#[cfg(test)]
pub(super) fn password_hash(password: &str) -> String {
    hex::encode_upper(Sha1::digest(password.as_bytes()))
}

fn parse_pwned_range_matching(
    body: &str,
    prefix: &str,
    wanted: impl Fn(&str) -> bool,
) -> HashMap<String, u64> {
    body.lines()
        .filter_map(|line| {
            let (suffix, count) = line.trim().split_once(':')?;
            let count = count.parse::<u64>().ok()?;
            if count == 0 {
                return None;
            }
            let mut hash = Zeroizing::new(format!("{prefix}{}", suffix.to_ascii_uppercase()));
            wanted(&hash).then(|| (std::mem::take(&mut *hash), count))
        })
        .collect()
}

// These hashes are password verifiers; clear additional audit-owned copies.
struct BreachTargets(HashSet<String>);
impl Drop for BreachTargets {
    fn drop(&mut self) {
        for mut hash in self.0.drain() {
            hash.zeroize();
        }
    }
}

struct BreachCheck {
    matches: HashMap<String, u64>,
    unchecked_prefixes: HashSet<String>,
    error: Option<String>,
}

async fn breached_hashes<'a>(password_hashes: impl Iterator<Item = &'a str>) -> BreachCheck {
    let mut targets = BreachTargets(HashSet::new());
    for hash in password_hashes {
        if !targets.0.contains(hash) {
            targets.0.insert(hash.to_owned());
        }
    }
    let targets = std::sync::Arc::new(targets);
    let prefixes = targets
        .0
        .iter()
        .map(|hash| hash[..5].to_string())
        .collect::<HashSet<_>>();
    let client = match crate::http::client(true)
        .timeout(std::time::Duration::from_secs(15))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            return BreachCheck {
                matches: HashMap::new(),
                unchecked_prefixes: prefixes,
                error: Some(format!("could not initialize breach checker: {error}")),
            };
        }
    };
    // Finish before the CLI's five-minute response timeout, retaining partial results.
    check_breached_prefixes(prefixes, std::time::Duration::from_secs(240), |prefix| {
        fetch_breached_prefix(client.clone(), prefix, std::sync::Arc::clone(&targets))
    })
    .await
}

async fn check_breached_prefixes<F, Fut>(
    prefixes: HashSet<String>,
    timeout: std::time::Duration,
    fetch: F,
) -> BreachCheck
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<HashMap<String, u64>, String>> + Send + 'static,
{
    let mut check = BreachCheck {
        matches: HashMap::new(),
        unchecked_prefixes: prefixes.clone(),
        error: None,
    };
    const MAX_CONCURRENT_REQUESTS: usize = 8;
    let mut pending = prefixes.into_iter();
    let mut requests = tokio::task::JoinSet::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let spawn = |requests: &mut tokio::task::JoinSet<_>, prefix: String| {
        let response = fetch(prefix.clone());
        requests.spawn(async move { (prefix, response.await) });
    };
    for prefix in pending.by_ref().take(MAX_CONCURRENT_REQUESTS) {
        spawn(&mut requests, prefix);
    }
    loop {
        let result = match tokio::time::timeout_at(deadline, requests.join_next()).await {
            Ok(Some(result)) => result,
            Ok(None) => break,
            Err(_) => {
                let message = "overall breach-check deadline exceeded";
                check.error = Some(match check.error.take() {
                    Some(error) => format!("{error}; {message}"),
                    None => message.into(),
                });
                break;
            }
        };
        match result {
            Ok((prefix, Ok(matches))) => {
                check.unchecked_prefixes.remove(&prefix);
                check.matches.extend(matches);
            }
            Ok((_, Err(error))) => {
                check.error.get_or_insert(error);
            }
            Err(error) => {
                check
                    .error
                    .get_or_insert_with(|| format!("breach-check task failed: {error}"));
            }
        }
        if let Some(prefix) = pending.next() {
            spawn(&mut requests, prefix);
        }
    }
    // Drop/abort pending requests immediately on deadline or completion.
    requests.abort_all();
    check
}

async fn fetch_breached_prefix(
    client: reqwest::Client,
    prefix: String,
    targets: std::sync::Arc<BreachTargets>,
) -> Result<HashMap<String, u64>, String> {
    const MAX_RANGE_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
    let response = client
        .get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
        .header("Add-Padding", "true")
        .send()
        .await
        .map_err(|error| format!("Pwned Passwords request failed: {error}"))?
        .error_for_status()
        .map_err(|error| format!("Pwned Passwords returned an error: {error}"))?;
    let mut response = response;
    let body = crate::http::read_limited(&mut response, MAX_RANGE_RESPONSE_BYTES, None)
        .await
        .map_err(|error| match error {
            crate::http::BodyError::Read(error) => {
                format!("could not read Pwned Passwords response: {error}")
            }
            _ => "Pwned Passwords returned an oversized response".to_string(),
        })?;
    let text = std::str::from_utf8(&body)
        .map_err(|error| format!("Pwned Passwords returned invalid UTF-8: {error}"))?;
    Ok(parse_pwned_range_matching(text, &prefix, |hash| {
        targets.0.contains(hash)
    }))
}

/// Password and identity verifiers stay fixed-size and wiped in session state.
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct AuditFact {
    revision: u64,
    digest: [u8; 20],
    identity_digest: [u8; 20],
    /// Wiped by its own drop once no snapshot shares it.
    #[zeroize(skip)]
    labels: std::sync::Arc<AuditLabels>,
    #[zeroize(skip)]
    changed: Option<jiff::Timestamp>,
}
fn audited(item: &Item) -> bool {
    item.active()
        && ItemKind::PASSWORD_KINDS.contains(&item.metadata.kind)
        && (item.metadata.kind == ItemKind::Login || !item.entry.password.is_empty())
}
impl AuditFact {
    fn new(item: &Item) -> Self {
        let identity = (
            format!(
                "{}:{}",
                item.metadata.kind,
                item.entry
                    .url
                    .as_deref()
                    .and_then(hostname)
                    .unwrap_or_else(|| item.entry.name.to_ascii_lowercase())
            ),
            item.entry
                .username
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
        );
        let mut hash = Sha1::new();
        hash.update((identity.0.len() as u64).to_le_bytes());
        hash.update(identity.0.as_bytes());
        hash.update(identity.1.as_bytes());
        let digest: [u8; 20] = Sha1::digest(item.entry.password.as_bytes()).into();
        Self {
            revision: item.revision,
            digest,
            identity_digest: hash.finalize().into(),
            labels: std::sync::Arc::new(AuditLabels {
                name: item.entry.name.clone(),
                username: item.entry.username.clone(),
                password_hash: hex::encode_upper(digest),
                password_changed: item.password_changed().to_owned(),
                identity,
            }),
            changed: crate::clock::parse(item.password_changed()),
        }
    }
}
#[derive(Default)]
pub(super) struct AuditCache {
    initialized: bool,
    facts: BTreeMap<usize, AuditFact>,
    passwords: HashMap<[u8; 20], std::collections::BTreeSet<usize>>,
    identities: HashMap<[u8; 20], std::collections::BTreeSet<usize>>,
    report: Option<ReportSlot>,
}
struct ReportSlot {
    revision: u64,
    options: AuditOptions,
    at: jiff::Timestamp,
    expires: Option<jiff::Timestamp>,
    value: std::sync::Arc<CachedAuditReport>,
}
pub(super) struct CachedAuditReport {
    snapshot: std::sync::OnceLock<AuditSnapshot>,
    report: std::sync::OnceLock<AuditReport>,
    reused: Vec<Vec<usize>>,
    duplicates: Vec<Vec<usize>>,
}
impl Drop for CachedAuditReport {
    fn drop(&mut self) {
        if let Some(report) = self.report.get_mut() {
            let wipe = |label: &mut AuditLabel| {
                label.name.zeroize();
                label.username.zeroize();
                label.password_changed.zeroize();
            };
            for label in report
                .weak
                .iter_mut()
                .chain(&mut report.stale)
                .chain(&mut report.missing_totp)
                .chain(report.reused.iter_mut().flatten())
                .chain(report.duplicates.iter_mut().flatten())
                .chain(&mut report.unchecked)
            {
                wipe(label);
            }
            for (label, _) in &mut report.breached {
                wipe(label);
            }
            report.breach_error.zeroize();
        }
    }
}
impl Drop for AuditCache {
    fn drop(&mut self) {
        for (mut digest, _) in self.passwords.drain().chain(self.identities.drain()) {
            digest.zeroize();
        }
    }
}
impl AuditCache {
    fn remove_group(
        groups: &mut HashMap<[u8; 20], std::collections::BTreeSet<usize>>,
        digest: &[u8; 20],
        id: usize,
    ) {
        if let Some(ids) = groups.get_mut(digest) {
            ids.remove(&id);
            if ids.is_empty()
                && let Some((mut digest, _)) = groups.remove_entry(digest)
            {
                digest.zeroize();
            }
        }
    }
    fn replace(&mut self, id: usize, item: Option<&Item>) {
        if let Some(old) = self.facts.remove(&id) {
            Self::remove_group(&mut self.passwords, &old.digest, id);
            Self::remove_group(&mut self.identities, &old.identity_digest, id);
        }
        if let Some(item) = item.filter(|item| audited(item)) {
            let fact = AuditFact::new(item);
            self.passwords.entry(fact.digest).or_default().insert(id);
            self.identities
                .entry(fact.identity_digest)
                .or_default()
                .insert(id);
            self.facts.insert(id, fact);
        }
    }
    pub(super) fn changed(
        &mut self,
        changed: &std::collections::BTreeSet<ItemId>,
        new: &BTreeMap<ItemId, Item>,
    ) {
        self.report = None;
        if !self.initialized {
            return;
        }
        for id in changed {
            let Ok(public) = id.public() else {
                // Unreachable for stored IDs; rebuild rather than guess.
                *self = Self::default();
                return;
            };
            self.replace(public, new.get(id));
        }
    }
    fn groups(groups: &HashMap<[u8; 20], std::collections::BTreeSet<usize>>) -> Vec<Vec<usize>> {
        let mut result: Vec<Vec<_>> = groups
            .values()
            .filter(|ids| ids.len() > 1)
            .map(|ids| ids.iter().copied().collect())
            .collect();
        result.sort_by_key(|ids| ids[0]);
        result
    }
}

impl Vault {
    #[cfg(test)]
    pub(crate) fn audit_snapshot(&self, options: &AuditOptions) -> AuditSnapshot {
        self.prepare_audit(options)
            .finish(|| false)
            .expect("uncancelled audit")
    }
    pub(crate) fn prepare_audit(&self, options: &AuditOptions) -> PendingAudit {
        self.prepare_audit_at(options, crate::clock::now())
    }
    pub(super) fn prepare_audit_at(
        &self,
        options: &AuditOptions,
        now: jiff::Timestamp,
    ) -> PendingAudit {
        let mut cache = query::cache_lock(&self.read_indexes().audit);
        if let Some(slot) = &cache.report
            && slot.revision == self.vault_revision()
            && slot.options == *options
            && now >= slot.at
            && slot.expires.is_none_or(|expires| now < expires)
            && slot.value.snapshot.get().is_some()
        {
            return PendingAudit {
                revision: self.vault_revision(),
                snapshot: AuditSnapshot {
                    entries: Vec::new(),
                    cached: Some(slot.value.clone()),
                },
                cold: Vec::new(),
                file: None,
                live: None,
            };
        }
        if !cache.initialized {
            for item in self.active_items().filter(|item| audited(item)) {
                cache.replace(item.entry.id, Some(item));
            }
            cache.initialized = true;
        }
        let mut cold = Vec::new();
        let mut expires = None;
        let stale_after = options.stale_days.and_then(crate::clock::days);
        // `AuditSnapshot` wipes the copied labels if this attempt is discarded.
        let mut snapshot = AuditSnapshot {
            entries: Vec::with_capacity(cache.facts.len()),
            cached: None,
        };
        let mut complete = true;
        for item in self.active_items().filter(|item| audited(item)) {
            let entry = &item.entry;
            let Some(fact) = cache
                .facts
                .get(&entry.id)
                .filter(|fact| fact.revision == item.revision)
            else {
                complete = false;
                break;
            };
            let stale = stale_after.is_some_and(|duration| {
                fact.changed.is_some_and(|changed| {
                    let stale = now.duration_since(changed) >= duration;
                    // The report stays valid until the next item turns stale.
                    if !stale && let Ok(boundary) = changed.checked_add(duration) {
                        expires = Some(
                            expires.map_or(boundary, |old: jiff::Timestamp| old.min(boundary)),
                        );
                    }
                    stale
                })
            });
            // Facts match this revision, so their labels normally match the
            // item; any difference is copied fresh, exactly as before.
            let labels = if fact.labels.name == entry.name
                && fact.labels.username == entry.username
                && fact.labels.password_changed == item.password_changed()
            {
                fact.labels.clone()
            } else {
                std::sync::Arc::new(AuditLabels {
                    name: entry.name.clone(),
                    username: entry.username.clone(),
                    password_hash: fact.labels.password_hash.clone(),
                    password_changed: item.password_changed().to_owned(),
                    identity: fact.labels.identity.clone(),
                })
            };
            snapshot.entries.push(AuditEntrySnapshot {
                id: entry.id,
                labels,
                weak: match item.strength.0.get() {
                    Some(score) => *score <= zxcvbn::Score::Two,
                    None => {
                        cold.push((entry.id, entry.password.clone(), item.strength.clone()));
                        false
                    }
                },
                stale,
                // Authenticator codes belong to website accounts.
                missing_totp: options.require_totp
                    && item.metadata.kind == ItemKind::Login
                    && item.authenticator.is_none(),
            });
        }
        // Every audited item has a current fact and there are no others, so
        // the cached groups name exactly these entries. Otherwise an update
        // missed the index: rebuild it from the items rather than trust it.
        if !complete || snapshot.entries.len() != cache.facts.len() {
            debug_assert!(false, "audit facts missed an item change");
            *cache = AuditCache::default();
            drop((cache, snapshot, cold));
            return self.prepare_audit_at(options, now);
        }
        let entries = std::mem::take(&mut snapshot.entries);
        let value = std::sync::Arc::new(CachedAuditReport {
            snapshot: Default::default(),
            report: Default::default(),
            reused: AuditCache::groups(&cache.passwords),
            duplicates: AuditCache::groups(&cache.identities),
        });
        cache.report = Some(ReportSlot {
            revision: self.vault_revision(),
            options: options.clone(),
            at: now,
            expires,
            value: value.clone(),
        });
        let file = (!cold.is_empty())
            .then(|| self.store.strength_file(self.data.vault_id))
            .flatten()
            .map(Box::new);
        // Every audited password is cold right after an unlock, so the score
        // file may then be pruned to the vault's passwords: these and those
        // of every other item, of any kind and in the trash, which the weak
        // list scores too. Only fingerprints are taken from the others.
        let live = file
            .as_ref()
            .filter(|_| cold.len() == entries.len())
            .map(|file| {
                self.data
                    .items
                    .values()
                    .filter(|item| !(item.active() && audited(item)))
                    .filter(|item| !item.entry.password.is_empty())
                    .map(|item| {
                        (
                            file.fingerprint(&item.entry.password),
                            item.strength.0.get().copied(),
                        )
                    })
                    .collect()
            });
        PendingAudit {
            revision: self.vault_revision(),
            snapshot: AuditSnapshot {
                entries,
                cached: Some(value),
            },
            file,
            live,
            cold,
        }
    }
    /// The strength score of item `id`'s password: cached, or scored now.
    pub(crate) fn password_score(&self, id: usize) -> Option<u8> {
        self.item(id).map(|item| u8::from(item.password_score()))
    }
    /// Cold scores a weak-password list needs, or `None` when all are cached.
    pub(crate) fn prepare_weak_list(&self, filter: &SearchFilter) -> Option<PendingScores> {
        if !filter.list.weak {
            return None;
        }
        let cold: Vec<_> = self
            .search_items(filter)
            .into_iter()
            .filter(|item| !item.entry.password.is_empty() && item.strength.0.get().is_none())
            .map(|item| (item.entry.password.clone(), item.strength.clone()))
            .collect();
        (!cold.is_empty()).then(|| PendingScores {
            file: self.store.strength_file(self.data.vault_id).map(Box::new),
            cold,
        })
    }
}

/// Only cold scores need temporary password copies; discard them before networking.
pub struct PendingAudit {
    pub(crate) revision: u64,
    snapshot: AuditSnapshot,
    cold: Vec<(usize, SecretString, CachedStrength)>,
    /// Where scores are recalled from and kept.
    file: Option<Box<strength::StrengthFile>>,
    /// When `cold` is every audited password: every other item's password
    /// fingerprint and cached score, so the file may be pruned.
    live: Option<Vec<(strength::Fingerprint, Option<zxcvbn::Score>)>>,
}
impl PendingAudit {
    pub(crate) fn finish(
        mut self,
        cancelled: impl Fn() -> bool,
    ) -> Result<AuditSnapshot, &'static str> {
        let scored: Vec<_> = self
            .cold
            .iter()
            .map(|(_, password, cache)| (password, cache))
            .collect();
        match &self.file {
            Some(file) => file
                .fill(&scored, cancelled, self.live.as_deref())
                .map(drop)?,
            None => score_passwords(&scored, cancelled)?,
        }
        let scores: HashMap<_, _> = self
            .cold
            .drain(..)
            .filter_map(|(id, _, cache)| cache.0.get().map(|score| (id, *score)))
            .collect();
        for entry in &mut self.snapshot.entries {
            if let Some(score) = scores.get(&entry.id) {
                entry.weak = *score <= zxcvbn::Score::Two;
            }
        }
        if let Some(cache) = &self.snapshot.cached {
            let snapshot = AuditSnapshot {
                entries: std::mem::take(&mut self.snapshot.entries),
                cached: None,
            };
            let _ = cache.snapshot.set(snapshot);
        }
        Ok(self.snapshot)
    }
}

/// Cold strength scores for a weak-password list, computed outside the vault
/// queue (or recalled from the score file) and kept for later sessions.
pub struct PendingScores {
    cold: Vec<(SecretString, CachedStrength)>,
    file: Option<Box<strength::StrengthFile>>,
}
impl PendingScores {
    pub(crate) fn finish(self, cancelled: impl Fn() -> bool) -> Result<(), &'static str> {
        let scored: Vec<_> = self
            .cold
            .iter()
            .map(|(password, cache)| (password, cache))
            .collect();
        match &self.file {
            Some(file) => file.fill(&scored, cancelled, None).map(drop),
            None => score_passwords(&scored, cancelled),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Passwords scored by zxcvbn on this thread (helpers count with their caller).
    pub(super) static SCORED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Score cold passwords on every available core. Reused passwords are scored
/// once. Only the calling thread polls `cancelled`; helpers stop before their
/// next password once it reports a change. No password is copied here.
pub(super) fn score_passwords(
    cold: &[(&SecretString, &CachedStrength)],
    cancelled: impl Fn() -> bool,
) -> Result<(), &'static str> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const CHANGED: &str = "Vault changed during audit; run it again";
    // Warm audits and already-scored weak lists need no thread discovery or
    // sorting. Keep cancellation checks even when there is no scoring work.
    if cold.is_empty() {
        return if cancelled() { Err(CHANGED) } else { Ok(()) };
    }
    let mut order: Vec<usize> = (0..cold.len()).collect();
    order.sort_unstable_by(|&a, &b| cold[a].0.expose().cmp(cold[b].0.expose()));
    let groups: Vec<&[usize]> = order
        .chunk_by(|&a, &b| cold[a].0.expose() == cold[b].0.expose())
        .collect();
    #[cfg(test)]
    SCORED.set(SCORED.get() + groups.len());
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let work = |poll: &dyn Fn() -> bool| {
        while !stop.load(Ordering::Relaxed) {
            if poll() {
                stop.store(true, Ordering::Relaxed);
                return;
            }
            let Some(group) = groups.get(next.fetch_add(1, Ordering::Relaxed)) else {
                return;
            };
            let (password, first) = cold[group[0]];
            let score = *first
                .0
                .get_or_init(|| zxcvbn::zxcvbn(password.expose(), &[]).score());
            for &member in &group[1..] {
                let _ = cold[member].1.0.set(score);
            }
        }
    };
    if cancelled() {
        return Err(CHANGED);
    }
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(groups.len());
    std::thread::scope(|scope| {
        for _ in 1..threads {
            scope.spawn(|| work(&|| false));
        }
        work(&cancelled);
    });
    if stop.load(Ordering::Relaxed) || cancelled() {
        return Err(CHANGED);
    }
    Ok(())
}

impl AuditSnapshot {
    pub(super) fn findings(
        &self,
        breached: Option<&HashMap<String, u64>>,
        breach_error: Option<&str>,
    ) -> AuditReport {
        if let Some(cache) = &self.cached
            && let Some(snapshot) = cache.snapshot.get()
        {
            if breached.is_none() && breach_error.is_none() {
                return cache
                    .report
                    .get_or_init(|| snapshot.compute_findings(None, None, Some(cache)))
                    .clone();
            }
            return snapshot.compute_findings(breached, breach_error, Some(cache));
        }
        self.compute_findings(breached, breach_error, None)
    }
    fn compute_findings(
        &self,
        breached: Option<&HashMap<String, u64>>,
        breach_error: Option<&str>,
        cached: Option<&CachedAuditReport>,
    ) -> AuditReport {
        let mut weak = Vec::new();
        let mut stale = Vec::new();
        let mut missing_totp = Vec::new();
        let mut breached_entries = Vec::new();
        let mut passwords: HashMap<&str, Vec<&AuditEntrySnapshot>> = HashMap::new();
        let mut identities: HashMap<&(String, String), Vec<&AuditEntrySnapshot>> = HashMap::new();
        let mut unhealthy = HashSet::new();

        for entry in &self.entries {
            if entry.weak {
                weak.push(entry);
                unhealthy.insert(entry.id);
            }
            if entry.stale {
                stale.push(entry);
                unhealthy.insert(entry.id);
            }
            if entry.missing_totp {
                missing_totp.push(entry);
                unhealthy.insert(entry.id);
            }
            if let Some(count) = breached
                .and_then(|hashes| hashes.get(&entry.password_hash))
                .copied()
            {
                breached_entries.push((entry, count));
                unhealthy.insert(entry.id);
            }
            if cached.is_none() {
                passwords
                    .entry(&entry.password_hash)
                    .or_default()
                    .push(entry);
                identities.entry(&entry.identity).or_default().push(entry);
            }
        }
        // Map iteration order is random; report groups by their lowest ID.
        fn groups<'a>(
            groups: impl Iterator<Item = Vec<&'a AuditEntrySnapshot>>,
        ) -> Vec<Vec<&'a AuditEntrySnapshot>> {
            let mut groups: Vec<_> = groups
                .filter(|entries| entries.len() > 1)
                .map(|mut entries| {
                    entries.sort_by_key(|entry| entry.id);
                    entries
                })
                .collect();
            groups.sort_by_key(|entries| entries[0].id);
            groups
        }
        let indexed_groups = |ids: &[Vec<usize>]| {
            ids.iter()
                .map(|ids| {
                    // `prepare_audit` checked that the facts match the entries.
                    ids.iter()
                        .filter_map(|id| {
                            let position = self.entries.binary_search_by_key(id, |e| e.id).ok()?;
                            Some(&self.entries[position])
                        })
                        .collect()
                })
                .collect()
        };
        let reused = cached.map_or_else(
            || groups(passwords.into_values()),
            |cache| indexed_groups(&cache.reused),
        );
        for entries in &reused {
            unhealthy.extend(entries.iter().map(|entry| entry.id));
        }
        let duplicates = cached.map_or_else(
            || groups(identities.into_values()),
            |cache| indexed_groups(&cache.duplicates),
        );
        for entries in &duplicates {
            unhealthy.extend(entries.iter().map(|entry| entry.id));
        }
        let healthy = self.entries.len().saturating_sub(unhealthy.len());
        let score = if self.entries.is_empty() {
            100
        } else {
            healthy * 100 / self.entries.len()
        };
        AuditReport {
            total: self.entries.len(),
            healthy,
            score,
            weak: weak.into_iter().map(AuditEntrySnapshot::label).collect(),
            reused: reused
                .into_iter()
                .map(|group| group.iter().map(|entry| entry.label()).collect())
                .collect(),
            duplicates: duplicates
                .into_iter()
                .map(|group| group.iter().map(|entry| entry.label()).collect())
                .collect(),
            stale: stale.into_iter().map(AuditEntrySnapshot::label).collect(),
            missing_totp: missing_totp
                .into_iter()
                .map(AuditEntrySnapshot::label)
                .collect(),
            breached: breached_entries
                .into_iter()
                .map(|(entry, count)| (entry.label(), count))
                .collect(),
            breach_error: breach_error.map(str::to_owned),
            unchecked: vec![],
        }
    }

    fn audit_entries(&self) -> &[AuditEntrySnapshot] {
        self.cached
            .as_ref()
            .and_then(|cache| cache.snapshot.get())
            .map_or(&self.entries, |snapshot| &snapshot.entries)
    }

    pub(crate) async fn audit(&self, check_breaches: bool) -> AuditOutcome {
        let breach_result = if check_breaches {
            Some(
                breached_hashes(
                    self.audit_entries()
                        .iter()
                        .map(|entry| entry.password_hash.as_str()),
                )
                .await,
            )
        } else {
            None
        };
        self.audit_outcome(breach_result.as_ref())
    }

    fn audit_outcome(&self, check: Option<&BreachCheck>) -> AuditOutcome {
        let mut report = self.findings(
            check.map(|check| &check.matches),
            check.and_then(|check| check.error.as_deref()),
        );
        if let Some(check) = check {
            let unchecked: Vec<_> = self
                .audit_entries()
                .iter()
                .filter(|entry| check.unchecked_prefixes.contains(&entry.password_hash[..5]))
                .collect();
            report.unchecked = unchecked
                .into_iter()
                .map(AuditEntrySnapshot::label)
                .collect();
        }

        AuditOutcome {
            report,
            incomplete: check
                .is_some_and(|check| check.error.is_some() || !check.unchecked_prefixes.is_empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    #[test]
    fn reused_and_duplicate_groups_are_ordered_by_id() {
        let entry = |id: usize, password: &str, identity: &str| AuditEntrySnapshot {
            id,
            labels: Arc::new(AuditLabels {
                name: format!("Item {id}"),
                username: None,
                password_hash: password.into(),
                password_changed: String::new(),
                identity: (identity.into(), String::new()),
            }),
            weak: false,
            stale: false,
            missing_totp: false,
        };
        let snapshot = AuditSnapshot {
            cached: None,
            entries: vec![
                entry(9, "b", "z"),
                entry(2, "a", "y"),
                entry(7, "a", "x"),
                entry(4, "b", "x"),
                entry(5, "c", "y"),
                entry(1, "c", "w"),
                entry(8, "d", "w"),
                entry(3, "d", "v"),
            ],
        };
        let ids = |groups: &[Vec<AuditLabel>]| -> Vec<Vec<usize>> {
            groups
                .iter()
                .map(|group| group.iter().map(|label| label.id).collect())
                .collect()
        };
        for _ in 0..8 {
            let report = snapshot.findings(None, None);
            assert_eq!(
                ids(&report.reused),
                [vec![1, 5], vec![2, 7], vec![3, 8], vec![4, 9]]
            );
            assert_eq!(
                ids(&report.duplicates),
                [vec![1, 8], vec![2, 5], vec![4, 7]]
            );
        }
    }

    #[test]
    fn range_parser_retains_only_target_hashes_and_ignores_padding() {
        let targets = HashSet::from(["FFFFFABCDE".to_string(), "FFFFF12345".to_string()]);
        let parsed = parse_pwned_range_matching(
            "abcde:12\r\n12345:0\r\n99999:42\r\nbroken\r\nABCDE:invalid\r\n",
            "FFFFF",
            |hash| targets.contains(hash),
        );
        assert_eq!(parsed, HashMap::from([("FFFFFABCDE".into(), 12)]));
    }

    #[tokio::test]
    async fn range_checks_bound_concurrency_and_preserve_complete_or_partial_results() {
        for (total, failures, known_breaches) in [
            (0, vec![], false),
            (1, vec![], false),
            (12, vec![], true),
            (12, vec![1, 6], true),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let active = Arc::new(AtomicUsize::new(0));
            let peak = Arc::new(AtomicUsize::new(0));
            let failed_prefixes: HashSet<String> =
                failures.into_iter().map(|id| format!("{id:05}")).collect();
            let prefixes = (0..total).map(|id| format!("{id:05}")).collect();
            let result = check_breached_prefixes(prefixes, Duration::from_secs(1), |prefix| {
                let calls = Arc::clone(&calls);
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                let failed = failed_prefixes.contains(&prefix);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(count, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    if failed {
                        Err("synthetic network failure".into())
                    } else if known_breaches {
                        Ok(HashMap::from([(format!("{prefix}{}", "A".repeat(35)), 42)]))
                    } else {
                        Ok(HashMap::new())
                    }
                }
            })
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), total);
            assert_eq!(peak.load(Ordering::SeqCst), total.min(8));
            assert_eq!(
                result.matches.len(),
                (total - failed_prefixes.len()) * usize::from(known_breaches)
            );
            assert_eq!(result.error.is_some(), !failed_prefixes.is_empty());
            assert_eq!(result.unchecked_prefixes, failed_prefixes);
        }
    }

    #[tokio::test]
    async fn overall_deadline_retains_results_and_cancels_hanging_ranges() {
        let dropped = Arc::new(AtomicUsize::new(0));
        struct Dropped(Arc<AtomicUsize>);
        impl Drop for Dropped {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let start = tokio::time::Instant::now();
        let result = check_breached_prefixes(
            HashSet::from(["00000".into(), "00001".into()]),
            Duration::from_millis(30),
            |prefix| {
                let dropped = Arc::clone(&dropped);
                async move {
                    if prefix == "00000" {
                        Ok(HashMap::from([("known-hash".into(), 42)]))
                    } else {
                        let _dropped = Dropped(dropped);
                        std::future::pending().await
                    }
                }
            },
        )
        .await;
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(result.matches.get("known-hash"), Some(&42));
        assert_eq!(result.unchecked_prefixes, HashSet::from(["00001".into()]));
        assert!(result.error.unwrap().contains("deadline exceeded"));
        tokio::task::yield_now().await;
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn audits_every_chosen_password_but_not_cards_or_empty_secrets() {
        let kinds = [
            ItemKind::Login,
            ItemKind::ApiSecret,
            ItemKind::Wifi,
            ItemKind::PaymentCard,
            ItemKind::Wifi,
        ];
        let mut vault = Vault::from_entries(
            kinds
                .iter()
                .enumerate()
                .map(|(index, _)| VaultEntry {
                    id: index + 1,
                    name: "Synthetic".into(),
                    // The last Wi-Fi network is open: it has no password.
                    password: if index == 4 { "" } else { "1234" }.into(),
                    ..Default::default()
                })
                .collect(),
            None,
        );
        for item in vault.data.items.values_mut() {
            item.metadata.kind = kinds[item.entry.id - 1];
        }
        let options = AuditOptions {
            require_totp: true,
            ..Default::default()
        };
        let report = vault.audit_snapshot(&options).findings(None, None);
        let ids = |labels: &[AuditLabel]| labels.iter().map(|l| l.id).collect::<Vec<_>>();
        // The card shares the password but neither counts nor reuses it.
        assert_eq!(report.total, 3);
        assert_eq!(ids(&report.weak), [1, 2, 3]);
        assert_eq!(report.reused.len(), 1);
        assert_eq!(ids(&report.reused[0]), [1, 2, 3]);
        // The same name is not a duplicate account across item types, and
        // only website logins are expected to have an authenticator.
        assert!(report.duplicates.is_empty());
        assert_eq!(ids(&report.missing_totp), [1]);
    }

    #[tokio::test]
    async fn partial_report_marks_unchecked_entries_without_exposing_passwords() {
        let passwords = [
            "synthetic-breached-password",
            "synthetic-unchecked-password",
        ];
        let vault = Vault::from_entries(
            passwords
                .iter()
                .enumerate()
                .map(|(index, password)| VaultEntry {
                    id: index + 1,
                    name: format!("Account {}", index + 1),
                    password: (*password).into(),
                    ..Default::default()
                })
                .collect(),
            None,
        );
        let snapshot = vault.audit_snapshot(&AuditOptions::default());
        let check = BreachCheck {
            matches: HashMap::from([(password_hash(passwords[0]), 42)]),
            unchecked_prefixes: HashSet::from([password_hash(passwords[1])[..5].to_owned()]),
            error: Some("synthetic network failure".into()),
        };
        let outcome = snapshot.audit_outcome(Some(&check));
        assert!(outcome.incomplete);
        assert_eq!(outcome.report.breached[0].0.id, 1);
        assert_eq!(outcome.report.unchecked[0].id, 2);
        let rendered = pm_client::presentation::audit(Default::default(), &outcome.report);
        assert!(
            rendered.contains("Found in known breaches (1):"),
            "{rendered}"
        );
        // Rows are aligned columns: ID, name, username.
        assert!(rendered.contains("#1  Account 1"), "{rendered}");
        assert!(rendered.contains("(seen 42 times)"), "{rendered}");
        assert!(
            rendered.contains("Not checked: #2  Account 2"),
            "{rendered}"
        );
        assert!(rendered.contains("1 of 2 passwords checked"), "{rendered}");
        for password in passwords {
            assert!(!rendered.contains(password));
        }
        assert!(!snapshot.audit(false).await.incomplete);
    }
}

#[cfg(test)]
mod scoring_tests {
    use super::*;

    #[test]
    fn parallel_scores_match_sequential_scores_and_reused_passwords_share_one() {
        let passwords: Vec<SecretString> = [
            "password1",
            "correct horse battery staple synthetic",
            "password1",
            "Zq8!vR2#mW5$kT9&",
            "letmein",
            "correct horse battery staple synthetic",
        ]
        .into_iter()
        .chain((0..40).map(|_| "qwerty"))
        .map(SecretString::from)
        .collect();
        let caches: Vec<CachedStrength> = passwords.iter().map(|_| Default::default()).collect();
        let cold: Vec<_> = passwords.iter().zip(&caches).collect();
        score_passwords(&cold, || false).unwrap();
        for (password, cache) in passwords.iter().zip(&caches) {
            assert_eq!(
                cache.0.get().copied(),
                Some(zxcvbn::zxcvbn(password.expose(), &[]).score())
            );
        }
        assert!(score_passwords(&[], || false).is_ok());
    }

    #[test]
    fn cancellation_stops_scoring_and_reports_a_change() {
        let passwords: Vec<SecretString> = (0..64)
            .map(|i| SecretString::from(format!("synthetic-{i}")))
            .collect();
        let caches: Vec<CachedStrength> = passwords.iter().map(|_| Default::default()).collect();
        let cold: Vec<_> = passwords.iter().zip(&caches).collect();
        assert!(score_passwords(&cold, || true).is_err());
        assert!(
            caches.iter().all(|cache| cache.0.get().is_none()),
            "a change before scoring starts must not score anything"
        );
        // A change during scoring is reported even if every score finished.
        let calls = std::cell::Cell::new(0);
        let result = score_passwords(&cold, || {
            calls.set(calls.get() + 1);
            calls.get() > 2
        });
        assert!(result.is_err());
    }
}
