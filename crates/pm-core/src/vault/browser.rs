use super::*;
use pm_contracts::{
    types::{BrowserItemQuery, SummaryField},
    vault::{ItemPage, LoginSaveReview},
};

/// JSON bytes of one browser listing page's summaries, far below the
/// browser's 1 MiB message limit.
pub const BROWSER_PAGE_BYTES: usize = 256 * 1024;
/// Summaries in one page, however small.
pub const BROWSER_PAGE_ITEMS: usize = 500;
pub const LISTING_CHANGED: &str = "The vault changed since this list was loaded; load it again";
/// Characters of each name, username, URL and tag a browser listing shows.
/// Searches still match the whole values; a listing only displays them.
pub const BROWSER_TEXT_CHARS: usize = 256;
/// URLs and tags a browser listing shows for one item.
pub const BROWSER_LIST_VALUES: usize = 16;

/// The start of `value`: at most [`BROWSER_TEXT_CHARS`] characters, then
/// "…" if anything was left out (noted in `cut`). Copied without copying the
/// rest.
fn preview(value: &str, cut: &std::cell::Cell<bool>) -> String {
    match value.char_indices().nth(BROWSER_TEXT_CHARS) {
        Some((end, _)) => {
            cut.set(true);
            format!("{}…", &value[..end])
        }
        None => value.to_owned(),
    }
}

/// The encoded size of `value` as JSON, without allocating it.
fn json_len(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_or(usize::MAX, |()| count.0)
}

fn pad(mac: &[u8]) -> [u8; 32] {
    let mut padded = [0; 32];
    let length = mac.len().min(32);
    padded[..length].copy_from_slice(&mac[..length]);
    padded
}
impl Vault {
    /// Android's legacy browser autofill API omits the page port. These are
    /// metadata-only choices for an explicit account/address picker, never an
    /// authorization to release a secret. Secret retrieval still checks the
    /// selected saved origin through the ordinary exact-origin API.
    pub(super) fn mobile_browser_choices(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> Vec<(ItemSummary, String)> {
        self.mobile_browser_choices_iter(origin, hostname_only, otp_only)
            .collect()
    }

    /// Ordered, lazy summaries for bounded mobile suggestion surfaces. Stop
    /// after limit + 1 choices to detect overflow without rendering the vault.
    pub(crate) fn mobile_browser_choices_iter(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> impl Iterator<Item = (ItemSummary, String)> + '_ {
        self.mobile_browser_matches_iter(origin, hostname_only, otp_only)
            .map(|(item, origin)| {
                let mut summary = self.summary(item);
                summary.has_totp = item.has_time_otp();
                (summary, origin)
            })
    }

    /// The items and saved origins behind `mobile_browser_choices_iter`, in
    /// the same order, without building summaries: callers that only show a
    /// name and username (suggestion chips) stop after the first few.
    pub(super) fn mobile_browser_matches_iter(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> impl Iterator<Item = (&Item, String)> + '_ {
        mobile_request(origin)
            .into_iter()
            .flat_map(move |requested| {
                self.origin_candidates(&requested, hostname_only)
                    .into_iter()
                    .filter_map(|id| self.item(id))
                    .filter(move |item| item.active() && mobile_candidate(item, otp_only))
                    .flat_map(move |item| {
                        let origins: std::collections::BTreeSet<_> =
                            mobile_matches(item, &requested, hostname_only)
                                .map(|saved| {
                                    if saved.port == 443 {
                                        format!("https://{}", saved.host)
                                    } else {
                                        format!("https://{}:{}", saved.host, saved.port)
                                    }
                                })
                                .collect();
                        origins.into_iter().map(move |origin| (item, origin))
                    })
            })
    }

    /// Whether `mobile_browser_choices` would offer item `id` for this origin.
    pub(super) fn mobile_browser_offers(
        &self,
        id: usize,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> bool {
        let Some(requested) = mobile_request(origin) else {
            return false;
        };
        self.item(id).is_some_and(|item| {
            item.active()
                && mobile_candidate(item, otp_only)
                && mobile_matches(item, &requested, hostname_only)
                    .next()
                    .is_some()
        })
    }

    pub fn browser_duo_items(&self, origin: &str) -> Vec<ItemSummary> {
        let Ok(url) = url::Url::parse(origin) else {
            return vec![];
        };
        let Some(host) = url.host_str() else {
            return vec![];
        };
        if url.scheme() != "https"
            || url.port_or_known_default() != Some(443)
            || !url.username().is_empty()
            || url.password().is_some()
            || !crate::duo::valid_host(host, "api-")
        {
            return vec![];
        }
        self.active_items()
            .filter(|i| {
                i.duo
                    .as_ref()
                    .is_some_and(|d| d.credentials.host.eq_ignore_ascii_case(host))
            })
            .map(|i| self.summary(i))
            .collect()
    }
    pub fn browser_logins(&self, domain: &str) -> Vec<ItemSummary> {
        let Some(requested) = parse_site(domain, false) else {
            return vec![];
        };
        self.origin_candidates(&requested, false)
            .into_iter()
            .filter_map(|id| self.item(id))
            .filter(|i| i.active() && item_matches_site(i, &requested))
            .map(|i| self.summary(i))
            .collect()
    }
    /// IDs of active logins with a password whose saved sites match the
    /// origin. The origin is parsed once and no summaries are built.
    pub(crate) fn site_login_ids(&self, domain: &str) -> Vec<usize> {
        let Some(requested) = parse_site(domain, false) else {
            return vec![];
        };
        self.origin_candidates(&requested, false)
            .into_iter()
            .filter_map(|id| self.item(id))
            .filter(|i| {
                i.active() && !i.entry.password.is_empty() && item_matches_site(i, &requested)
            })
            .map(|i| i.entry.id)
            .collect()
    }
    /// An active login with this ID whose saved sites match the origin.
    fn site_login(&self, origin: &str, id: usize) -> Option<&Item> {
        let requested = parse_site(origin, false)?;
        self.item(id)
            .filter(|item| item.active() && item_matches_site(item, &requested))
    }
    pub(crate) fn browser_login_revision(&self, origin: &str, id: usize) -> Option<u64> {
        self.site_login(origin, id).map(|item| item.revision)
    }
    pub fn browser_login(&self, domain: &str, id: usize) -> Option<BrowserLogin> {
        let item = self.site_login(domain, id)?;
        Some(BrowserLogin {
            id,
            revision: item.revision,
            name: item.entry.name.clone(),
            username: item.entry.username.clone(),
            password: item.entry.password.clone(),
            has_totp: item.authenticator.is_some(),
        })
    }
    /// How a captured sign-in relates to the logins saved for the origin
    /// (see [`LoginSaveReview`]), from this one snapshot. No secret leaves the
    /// vault: the password is only compared here.
    pub fn browser_login_save_review(
        &self,
        domain: &str,
        username: &str,
        password: &str,
    ) -> LoginSaveReview {
        let Some(requested) = parse_site(domain, false) else {
            return LoginSaveReview::default();
        };
        let candidates: Vec<&Item> = self
            .origin_candidates(&requested, false)
            .into_iter()
            .filter_map(|id| self.item(id))
            .filter(|item| item.active() && item_matches_site(item, &requested))
            .collect();
        self.login_save_review(&candidates, username, password)
    }
    /// The one add-or-update rule for saving a captured sign-in, shared by the
    /// browser extension and Android. `candidates` are the logins saved for
    /// the site, in the order the client lists them.
    pub(super) fn login_save_review(
        &self,
        candidates: &[&Item],
        username: &str,
        password: &str,
    ) -> LoginSaveReview {
        let already_saved = candidates
            .iter()
            .find(|item| login_holds(item, username, password))
            .map(|item| self.summary(item));
        let username_matches: Vec<usize> = candidates
            .iter()
            .filter(|item| !username.trim().is_empty() && same_username(item, username))
            .map(|item| item.entry.id)
            .collect();
        let target = username_matches
            .first()
            .and_then(|id| candidates.iter().find(|item| item.entry.id == *id))
            .or(candidates.first())
            .map(|item| self.summary(item));
        LoginSaveReview {
            already_saved,
            // Change-password forms rarely show the username. With one saved
            // login for the site, the new password almost certainly belongs to it.
            prefer_update: username.trim().is_empty() && candidates.len() == 1,
            candidates: candidates.iter().map(|item| self.summary(item)).collect(),
            username_matches,
            target,
        }
    }
    /// One byte-bounded page of a browser listing (see [`BrowserItemQuery`]).
    /// Without an origin only payment cards and identities are listed. The
    /// match order is the listing order of [`Self::browser_logins`] and
    /// [`Self::browser_autofill`], so pages of one revision line up.
    pub fn browser_items(&mut self, query: &BrowserItemQuery) -> Result<ItemPage, VaultError> {
        let autofill = |kind: ItemKind| matches!(kind, ItemKind::PaymentCard | ItemKind::Identity);
        if query.origin.is_none() && query.kind.is_some_and(|kind| !autofill(kind)) {
            return Err(VaultError::Validation(
                "Without a site, the browser lists only payment cards and identities".into(),
            ));
        }
        if query.search.len() > 256 || query.fields.len() > 3 {
            return Err(VaultError::Validation("Invalid browser listing".into()));
        }
        let offset = match &query.cursor {
            Some(cursor) => self
                .listing_offset(query, cursor)
                .ok_or_else(|| VaultError::Conflict(LISTING_CHANGED.into()))?,
            None => 0,
        };
        let needle = Zeroizing::new(query.search.trim().to_lowercase());
        let matches = |item: &Item| {
            query.kind.is_none_or(|kind| item.metadata.kind == kind)
                && (!query.authenticator || item.authenticator.is_some())
                && (needle.is_empty()
                    || [
                        Some(item.entry.name.as_str()),
                        item.entry.username.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    .chain(item.urls())
                    .any(|value| Zeroizing::new(value.to_lowercase()).contains(needle.as_str())))
        };
        let listed: Vec<&Item> = match &query.origin {
            Some(origin) => match parse_site(origin, false) {
                Some(requested) => self
                    .origin_candidates(&requested, false)
                    .into_iter()
                    .filter_map(|id| self.item(id))
                    .filter(|i| i.active() && item_matches_site(i, &requested) && matches(i))
                    .collect(),
                None => vec![],
            },
            None => self
                .active_items()
                .filter(|i| autofill(i.metadata.kind) && matches(i))
                .collect(),
        };
        let total = listed.len();
        if offset > total {
            return Err(VaultError::Conflict(LISTING_CHANGED.into()));
        }
        let mut items = Vec::new();
        let mut bytes = 0;
        let mut truncated = false;
        for item in &listed[offset..] {
            let (summary, cut) = browser_summary(item, &query.fields);
            // Every summary is bounded, so a page always holds at least one
            // and makes progress.
            let size = json_len(&summary) + 1;
            if !items.is_empty()
                && (bytes + size > BROWSER_PAGE_BYTES || items.len() == BROWSER_PAGE_ITEMS)
            {
                break;
            }
            bytes += size;
            truncated |= cut;
            items.push(summary);
        }
        let end = offset + items.len();
        let cursor = (end < total).then(|| self.listing_cursor(query, end));
        Ok(ItemPage {
            cursor,
            revision: self.data.revision,
            facets: None,
            items,
            total,
            truncated,
        })
    }
    /// The MAC binding a cursor to this vault, its revision, the query and
    /// the offset it continues from.
    fn listing_mac(&mut self, query: &BrowserItemQuery, offset: usize) -> [u8; 16] {
        let key = *self.metadata.listing_key.get_or_insert_with(rand::random);
        let unpaged = BrowserItemQuery {
            cursor: None,
            ..query.clone()
        };
        let mut hasher = blake3::Hasher::new_keyed(&key);
        hasher.update(&self.data.vault_id);
        hasher.update(&self.data.revision.to_be_bytes());
        hasher.update(&(offset as u64).to_be_bytes());
        hasher.update(&serde_json::to_vec(&unpaged).expect("queries serialize"));
        let mut unpaged = unpaged;
        unpaged.zeroize();
        let mut mac = [0; 16];
        mac.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        mac
    }
    fn listing_cursor(&mut self, query: &BrowserItemQuery, offset: usize) -> String {
        format!(
            "{offset:x}.{}",
            hex::encode(self.listing_mac(query, offset))
        )
    }
    /// The offset a cursor continues from, if this vault issued it for this
    /// query at its current revision.
    fn listing_offset(&mut self, query: &BrowserItemQuery, cursor: &str) -> Option<usize> {
        let (offset, mac) = cursor.split_once('.')?;
        if offset.is_empty() || offset.len() > 8 || mac.len() != 32 {
            return None;
        }
        let offset = usize::from_str_radix(offset, 16).ok()?;
        let mac = hex::decode(mac).ok()?;
        let expected = self.listing_mac(query, offset);
        // Constant time, though a cursor is not a secret.
        (blake3::Hash::from_bytes(pad(&expected)) == blake3::Hash::from_bytes(pad(&mac)))
            .then_some(offset)
    }
    pub fn browser_autofill(&self) -> Vec<ItemSummary> {
        self.active_items()
            .filter(|i| matches!(i.metadata.kind, ItemKind::PaymentCard | ItemKind::Identity))
            .map(|i| self.summary(i))
            .collect()
    }
    pub fn browser_autofill_item(&self, id: usize) -> Option<AutofillItem> {
        let item = self.item(id).filter(|i| {
            i.active() && matches!(i.metadata.kind, ItemKind::PaymentCard | ItemKind::Identity)
        })?;
        Some(AutofillItem {
            id,
            revision: item.revision,
            name: item.entry.name.clone(),
            kind: item.metadata.kind,
            username: item.entry.username.clone(),
            values: item.fill_values(),
        })
    }
}
/// Keys contain normalized public origins only and wipe their host on drop.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct OriginKey {
    scheme: u8,
    host: String,
    port: u16,
}
impl OriginKey {
    fn new(site: &Site, host: &str, port: u16) -> Self {
        Self {
            scheme: u8::from(site.scheme == "https"),
            host: host.to_owned(),
            port,
        }
    }
}
#[derive(Default)]
pub(super) struct OriginIndex {
    exact: BTreeMap<OriginKey, std::collections::BTreeSet<usize>>,
    wildcard: BTreeMap<OriginKey, std::collections::BTreeSet<usize>>,
}
impl OriginIndex {
    fn item(&mut self, item: &Item, add: bool) {
        if !item.active() || item.metadata.kind != ItemKind::Login {
            return;
        }
        for site in cached_sites(item) {
            let entries = if site.wildcard {
                &mut self.wildcard
            } else {
                &mut self.exact
            };
            let key = OriginKey::new(site, &site.host, site.port);
            if add {
                entries.entry(key).or_default().insert(item.entry.id);
            } else if let Some(ids) = entries.get_mut(&key) {
                ids.remove(&item.entry.id);
                if ids.is_empty() {
                    entries.remove(&key);
                }
            }
        }
    }
    pub(super) fn replace(&mut self, old: Option<&Item>, new: Option<&Item>) {
        if let Some(old) = old {
            self.item(old, false);
        }
        if let Some(new) = new {
            self.item(new, true);
        }
    }
    fn candidates(&self, requested: &Site, hostname_only: bool) -> Vec<usize> {
        let mut ids = std::collections::BTreeSet::new();
        if hostname_only {
            let first = OriginKey::new(requested, &requested.host, 0);
            let last = OriginKey::new(requested, &requested.host, u16::MAX);
            for (_, matches) in self.exact.range(first..=last) {
                ids.extend(matches);
            }
        } else {
            if let Some(matches) =
                self.exact
                    .get(&OriginKey::new(requested, &requested.host, requested.port))
            {
                ids.extend(matches);
            }
            // Only strict suffixes are considered: a wildcard never offers its apex.
            for (offset, _) in requested.host.match_indices('.') {
                let host = &requested.host[offset + 1..];
                if let Some(matches) =
                    self.wildcard
                        .get(&OriginKey::new(requested, host, requested.port))
                {
                    ids.extend(matches);
                }
            }
        }
        ids.into_iter().collect()
    }
}
impl Vault {
    fn origin_candidates(&self, requested: &Site, hostname_only: bool) -> Vec<usize> {
        let mut index = query::cache_lock(&self.read_indexes().browser);
        index
            .get_or_insert_with(|| {
                let mut index = OriginIndex::default();
                for item in self.active_items() {
                    index.item(item, true);
                }
                index
            })
            .candidates(requested, hostname_only)
    }
}

// Normalized sites contain metadata only and are erased with the item/session.
#[derive(Debug, Default, Clone)]
pub(super) struct CachedSites(std::sync::OnceLock<std::sync::Arc<Vec<Site>>>);
impl PartialEq for CachedSites {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
/// Whether a login already holds this password and, when one was captured,
/// this username (ignoring case and surrounding space, as sites do for
/// emails). The password comparison is constant time.
pub(super) fn login_holds(item: &Item, username: &str, password: &str) -> bool {
    item.metadata.kind == ItemKind::Login
        && (username.trim().is_empty() || same_username(item, username))
        && bool::from(subtle::ConstantTimeEq::ct_eq(
            item.entry.password.expose().as_bytes(),
            password.as_bytes(),
        ))
}
/// Whether the login's saved username is `username`, ignoring case and
/// surrounding space, as sites do for emails.
fn same_username(item: &Item, username: &str) -> bool {
    let username = username.trim().to_lowercase();
    item.entry
        .username
        .as_deref()
        .is_some_and(|saved| saved.trim().to_lowercase() == username)
}
/// The item's saved sites, parsed once and reset whenever the item changes.
fn cached_sites(item: &Item) -> &[Site] {
    item.sites.0.get_or_init(|| {
        std::sync::Arc::new(
            item.urls()
                .filter_map(|value| parse_site(value, true))
                .collect(),
        )
    })
}
fn item_matches_site(item: &Item, requested: &Site) -> bool {
    item.metadata.kind == ItemKind::Login
        && !(item.entry.password.is_empty() && item.is_passkey())
        && cached_sites(item)
            .iter()
            .any(|saved| site_matches(saved, requested))
}
/// Android's legacy browser API: an exact HTTPS page host, port optional.
fn mobile_request(origin: &str) -> Option<Site> {
    parse_site(origin, false).filter(|site| site.scheme == "https")
}
fn mobile_candidate(item: &Item, otp_only: bool) -> bool {
    item.metadata.kind == ItemKind::Login
        && if otp_only {
            item.has_time_otp()
        } else {
            !item.entry.password.is_empty()
        }
}
/// Saved HTTPS sites naming exactly the requested host: never a wildcard.
fn mobile_matches<'a>(
    item: &'a Item,
    requested: &'a Site,
    hostname_only: bool,
) -> impl Iterator<Item = &'a Site> {
    cached_sites(item).iter().filter(move |saved| {
        saved.scheme == "https"
            && !saved.wildcard
            && saved.host == requested.host
            && (hostname_only || saved.port == requested.port)
    })
}

#[derive(Debug, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct Site {
    scheme: String,
    host: String,
    port: u16,
    wildcard: bool,
}

fn parse_site(value: &str, allow_wildcard: bool) -> Option<Site> {
    // URL parsers normalize backslashes and strip some controls. Reject them
    // rather than silently changing the meaning of a saved site identity.
    if value.chars().any(|c| c.is_control() || c == '\\') {
        return None;
    }
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (scheme, remainder) = value.split_once("://").unwrap_or(("https", value));
    let wildcard = remainder.starts_with("*.");
    if wildcard && !allow_wildcard {
        return None;
    }
    let remainder = if wildcard { &remainder[2..] } else { remainder };
    let parsed = url::Url::parse(&format!("{scheme}://{remainder}")).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.trim_end_matches('.').to_string();
    if host.is_empty() || host.contains('*') {
        return None;
    }
    if wildcard
        && (!matches!(parsed.host(), Some(url::Host::Domain(_)))
            || psl::domain_str(&host) != Some(host.as_str()))
    {
        return None;
    }
    Some(Site {
        scheme: parsed.scheme().to_string(),
        host,
        port: parsed.port_or_known_default()?,
        wildcard,
    })
}

pub(super) fn hostname(value: &str) -> Option<String> {
    let site = parse_site(value, true)?;
    Some(if site.wildcard {
        format!("*.{}", site.host)
    } else {
        site.host.clone()
    })
}

#[cfg(test)]
pub(super) fn hosts_match(saved_url: &str, requested_url: &str) -> bool {
    parse_site(requested_url, false)
        .is_some_and(|requested| saved_matches_site(saved_url, &requested))
}

#[cfg(test)]
fn saved_matches_site(saved_url: &str, requested: &Site) -> bool {
    let Some(saved) = parse_site(saved_url, true) else {
        return false;
    };
    site_matches(&saved, requested)
}

fn site_matches(saved: &Site, requested: &Site) -> bool {
    if saved.scheme != requested.scheme || saved.port != requested.port {
        return false;
    }
    if saved.wildcard {
        return requested.host != saved.host
            && requested
                .host
                .strip_suffix(saved.host.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    saved.host == requested.host
}

/// An item as a browser listing shows it: the requested display fields (all
/// when none are named), each cut to a bounded preview, so one summary stays
/// far below [`BROWSER_PAGE_BYTES`] whatever was imported. The ID and
/// revision are exact. True when something shown was cut, so a search over
/// the summary is not authoritative.
fn browser_summary(item: &Item, fields: &[SummaryField]) -> (ItemSummary, bool) {
    let shown = |field: SummaryField| fields.is_empty() || fields.contains(&field);
    let cut = std::cell::Cell::new(false);
    let preview = |value: &str| preview(value, &cut);
    let urls = if shown(SummaryField::Urls) {
        cut.set(cut.get() || item.urls().nth(BROWSER_LIST_VALUES).is_some());
        item.urls().take(BROWSER_LIST_VALUES).map(preview).collect()
    } else {
        Vec::new()
    };
    let tags = if shown(SummaryField::Tags) {
        let tags = &item.metadata.tags;
        cut.set(cut.get() || tags.len() > BROWSER_LIST_VALUES);
        tags.iter()
            .take(BROWSER_LIST_VALUES)
            .map(|tag| preview(tag))
            .collect()
    } else {
        Vec::new()
    };
    let summary = ItemSummary {
        id: item.entry.id,
        revision: item.revision,
        name: preview(&item.entry.name),
        username: item
            .entry
            .username
            .as_deref()
            .filter(|_| shown(SummaryField::Username))
            .map(preview),
        kind: item.metadata.kind,
        urls,
        has_totp: item.authenticator.is_some(),
        has_duo: item.duo.is_some(),
        tags,
        favorite: item.metadata.favorite,
    };
    (summary, cut.get())
}

#[cfg(test)]
mod origin_index_tests {
    use super::*;
    use crate::vault::query::read_reference::{Lcg, ORIGINS, read_edits, read_fixture};

    /// The whole-vault scans these lookups used before the origin index.
    fn check(vault: &Vault, step: &str) {
        for origin in ORIGINS {
            let linear = |requested: &Site| -> Vec<&Item> {
                vault
                    .active_items()
                    .filter(|item| item_matches_site(item, requested))
                    .collect()
            };
            let expected: Vec<usize> = parse_site(origin, false)
                .map(|requested| linear(&requested).iter().map(|i| i.entry.id).collect())
                .unwrap_or_default();
            let logins: Vec<usize> = vault.browser_logins(origin).iter().map(|s| s.id).collect();
            assert_eq!(logins, expected, "{step}: {origin}");
            let with_password: Vec<usize> = parse_site(origin, false)
                .map(|requested| {
                    linear(&requested)
                        .iter()
                        .filter(|item| !item.entry.password.is_empty())
                        .map(|i| i.entry.id)
                        .collect()
                })
                .unwrap_or_default();
            assert_eq!(
                vault.site_login_ids(origin),
                with_password,
                "{step}: {origin}"
            );
            for (username, password) in [("alice", "password"), ("", "x"), ("nobody", "")] {
                let expected = parse_site(origin, false)
                    .map_or_else(LoginSaveReview::default, |requested| {
                        vault.login_save_review(&linear(&requested), username, password)
                    });
                assert_eq!(
                    json(&vault.browser_login_save_review(origin, username, password)),
                    json(&expected),
                    "{step}: {origin}"
                );
            }
            for hostname_only in [false, true] {
                for otp_only in [false, true] {
                    let expected: Vec<_> = mobile_request(origin)
                        .into_iter()
                        .flat_map(|requested| {
                            vault
                                .active_items()
                                .filter(|item| mobile_candidate(item, otp_only))
                                .flat_map(|item| {
                                    let origins: std::collections::BTreeSet<_> =
                                        mobile_matches(item, &requested, hostname_only)
                                            .map(|saved| {
                                                if saved.port == 443 {
                                                    format!("https://{}", saved.host)
                                                } else {
                                                    format!("https://{}:{}", saved.host, saved.port)
                                                }
                                            })
                                            .collect();
                                    origins.into_iter().map(move |origin| {
                                        let mut summary = vault.summary(item);
                                        summary.has_totp = item.has_time_otp();
                                        (summary, origin)
                                    })
                                })
                                .collect::<Vec<_>>()
                        })
                        .collect();
                    assert_eq!(
                        json(&vault.mobile_browser_choices(origin, hostname_only, otp_only)),
                        json(&expected),
                        "{step}: {origin} {hostname_only} {otp_only}"
                    );
                }
            }
        }
    }
    fn json<T: serde::Serialize>(value: &T) -> serde_json::Value {
        serde_json::to_value(value).unwrap()
    }

    #[test]
    fn origin_index_matches_whole_vault_scans_across_edits() {
        for (size, seed) in [(60, 11), (400, 12)] {
            let mut vault = read_fixture(size, seed);
            let mut rng = Lcg(seed);
            check(&vault, "initial");
            for round in 0..2 {
                for (index, edit) in read_edits().iter().enumerate() {
                    edit(&mut vault, &mut rng);
                    check(&vault, &format!("round {round} edit {index}"));
                }
            }
        }
    }
}
