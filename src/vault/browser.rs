use super::*;
use pm_contracts::vault::LoginSaveReview;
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
        let Some(requested) = mobile_request(origin) else {
            return vec![];
        };
        self.active_items()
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
                    let mut summary = self.summary(item);
                    summary.has_totp = item.has_time_otp();
                    (summary, origin)
                })
            })
            .collect()
    }

    /// IDs of the items `mobile_browser_choices` would offer, without building
    /// a summary or origin label for each.
    pub(super) fn mobile_browser_ids(
        &self,
        origin: &str,
        hostname_only: bool,
        otp_only: bool,
    ) -> Vec<usize> {
        let Some(requested) = mobile_request(origin) else {
            return vec![];
        };
        self.active_items()
            .filter(|item| {
                mobile_candidate(item, otp_only)
                    && mobile_matches(item, &requested, hostname_only)
                        .next()
                        .is_some()
            })
            .map(|item| item.entry.id)
            .collect()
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
        self.active_items()
            .filter(|i| item_matches_site(i, &requested))
            .map(|i| self.summary(i))
            .collect()
    }
    /// IDs of active logins with a password whose saved sites match the
    /// origin. The origin is parsed once and no summaries are built.
    pub(crate) fn site_login_ids(&self, domain: &str) -> Vec<usize> {
        let Some(requested) = parse_site(domain, false) else {
            return vec![];
        };
        self.active_items()
            .filter(|i| !i.entry.password.is_empty() && item_matches_site(i, &requested))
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
            .active_items()
            .filter(|item| item_matches_site(item, &requested))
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
// Normalized sites contain metadata only and are erased with the item/session.
#[derive(Debug, Default, Clone)]
pub(super) struct CachedSites(std::sync::Arc<std::sync::OnceLock<Vec<Site>>>);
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
        item.urls()
            .filter_map(|value| parse_site(value, true))
            .collect()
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
