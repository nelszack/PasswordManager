use super::*;
use iced::{Color, theme::Palette};
use pm_service::config::Appearance;

/// Tool results (search, trash, audit) per page.
pub(super) const PAGE_SIZE: usize = 50;
/// Vault list items per page; long enough that most vaults scroll as one list.
pub(super) const ITEM_PAGE_SIZE: usize = 200;

/// Shared bounds for the item list and tool results. Empty lists retain page 1.
pub(super) struct Page {
    pub index: usize,
    pub pages: usize,
    pub range: std::ops::Range<usize>,
}
impl Page {
    pub fn new(requested: usize, total: usize) -> Self {
        Self::sized(requested, total, PAGE_SIZE)
    }
    /// The vault item list's page window.
    pub fn items(requested: usize, total: usize) -> Self {
        Self::sized(requested, total, ITEM_PAGE_SIZE)
    }
    fn sized(requested: usize, total: usize, size: usize) -> Self {
        let pages = total.div_ceil(size).max(1);
        let index = requested.min(pages - 1);
        let start = index * size;
        Self {
            index,
            pages,
            range: start..start.saturating_add(size).min(total),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SettingsSection {
    #[default]
    Appearance,
    Vault,
    Security,
    Passwords,
    Recovery,
    Connection,
    Sync,
}

impl SettingsSection {
    pub const ALL: [Self; 7] = [
        Self::Appearance,
        Self::Vault,
        Self::Security,
        Self::Passwords,
        Self::Recovery,
        Self::Sync,
        Self::Connection,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Appearance => "Appearance",
            Self::Vault => "This vault",
            Self::Security => "Security",
            Self::Passwords => "Passwords",
            Self::Recovery => "Recovery",
            Self::Connection => "Browser & service",
            Self::Sync => "Sync",
        }
    }
}

impl std::fmt::Display for SettingsSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.title())
    }
}

/// The order of the vault list. The list itself is kept in name order; the
/// service supplies the others, since a summary carries no dates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum ItemSort {
    #[default]
    Name,
    NameReversed,
    Changed,
    Added,
    OldestPassword,
}

impl ItemSort {
    pub const ALL: [Self; 5] = [
        Self::Name,
        Self::NameReversed,
        Self::Changed,
        Self::Added,
        Self::OldestPassword,
    ];

    /// How to ask the service for this order: the field, and whether it is
    /// descending. `None` when the name order already answers it.
    pub fn requested(self) -> Option<(SortField, bool)> {
        match self {
            Self::Name | Self::NameReversed => None,
            Self::Changed => Some((SortField::Modified, true)),
            Self::Added => Some((SortField::Created, true)),
            Self::OldestPassword => Some((SortField::PasswordAge, false)),
        }
    }

    /// Which of `count` matching items the list shows at `position`.
    pub fn index(self, position: usize, count: usize) -> usize {
        if self == Self::NameReversed {
            count - 1 - position
        } else {
            position
        }
    }
}

impl std::fmt::Display for ItemSort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name => "A–Z",
            Self::NameReversed => "Z–A",
            Self::Changed => "Recently changed",
            Self::Added => "Recently added",
            Self::OldestPassword => "Oldest password",
        })
    }
}

/// Where the service placed each item in an order other than by name.
struct ListOrder {
    sort: ItemSort,
    ranks: std::collections::HashMap<usize, usize, IdHash>,
}

impl ListOrder {
    /// Items added since the order was read are the newest ones.
    fn rank(&self, id: usize) -> usize {
        self.ranks
            .get(&id)
            .copied()
            .unwrap_or(if self.sort == ItemSort::OldestPassword {
                usize::MAX
            } else {
                0
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ScaleChoice(pub u16);
impl std::fmt::Display for ScaleChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self.0 {
            // In increasing order, so each step reads larger than the last.
            115 => "Large",
            130 => "Larger",
            150 => "Extra large",
            175 => "Huge",
            200 => "Largest",
            _ => "Standard",
        };
        write!(f, "{}% · {label}", self.0)
    }
}

#[derive(Default)]
struct ChoiceCache {
    vaults: Vec<String>,
    names: std::collections::BTreeMap<String, String>,
    choices: Vec<vault_names::Choice>,
}
/// Everything shown for one vault session: the item list, its filters and
/// caches, the open item with its editor and confirmations, the selection,
/// and PINs typed for that session. Locking, switching vaults or losing the
/// service replaces it whole, so nothing outlives the session it belongs to.
#[derive(Default)]
pub(super) struct VaultView {
    pub items: Vec<ItemSummary>,
    /// Changes whenever `items` or the matching rows change (see [`next_epoch`]),
    /// so the list rebuilds its rows only then.
    pub items_epoch: u64,
    pub matches_epoch: std::cell::Cell<u64>,
    /// The item list's scroll offset and height, for rendering only visible rows.
    pub scroll_y: f32,
    pub viewport_height: f32,
    /// The rest of the list, fetched in the background after its first page.
    pub loading: Option<ListLoading>,
    /// Tags across the whole vault, returned with the first page.
    pub facets: Option<Vec<String>>,
    /// The vault revision the item list was read at.
    pub items_revision: Option<u64>,
    pub query: String,
    pub item_page: usize,
    pub kind: Option<ItemKind>,
    pub tag: Option<String>,
    pub favorites_only: bool,
    /// The open item. Closing it also closes its editor and confirmations
    /// ([`VaultView::close_item`]).
    pub item: Option<ItemDetail>,
    pub editor: Editor,
    pub delete_confirm: bool,
    /// The attachment awaiting removal confirmation on the open item.
    pub remove_attachment: Option<AttachmentRemoval>,
    /// When revealed secrets are hidden again.
    pub reveal_until: Option<Instant>,
    /// Selection mode in the item list; `None` outside it.
    pub selection: Option<super::Selection>,
    /// The item just moved to trash and the session it can be restored in.
    pub undo_trash: Option<(usize, String)>,
    /// The vault file and session this window unlocked.
    pub active_vault: Option<(String, String)>,
    /// The master password or passkey PIN typed to confirm the first request.
    pub passkey_secret: SecretString,
    /// New passkey PIN and its confirmation in Settings → Security.
    pub pin_new: SecretString,
    pub pin_confirm: SecretString,
    matching: std::cell::RefCell<Option<MatchingItems>>,
    order: Option<ListOrder>,
    /// The order last asked for, and the `items_epoch` it was asked for, so a
    /// changed list is ordered again but a failed request is not repeated.
    pub order_requested: Option<(ItemSort, u64)>,
    /// Distinct tags of the loaded items, sorted; rebuilt when the items change.
    tags: std::cell::RefCell<Option<Vec<String>>>,
    search_text: std::cell::RefCell<std::collections::HashMap<usize, SearchText, IdHash>>,
}

/// A process-wide counter, so an epoch never repeats, even across vault sessions.
pub(super) fn next_epoch() -> u64 {
    static EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The whole list, requested after its first page is shown.
pub(super) struct ListLoading {
    /// Items in the vault when the first page was read.
    pub total: usize,
    /// Identifies this load; replies for another are ignored.
    pub generation: u64,
}

impl Drop for VaultView {
    fn drop(&mut self) {
        self.query.zeroize();
    }
}

impl VaultView {
    /// Close the open item, its editor and any confirmation shown on it.
    pub fn close_item(&mut self) {
        self.item = None;
        self.editor = Editor::Closed;
        self.delete_confirm = false;
        self.remove_attachment = None;
    }
}

pub(super) struct State {
    choices: std::cell::RefCell<ChoiceCache>,
    pub sort: ItemSort,
    /// Where closing the window stands.
    pub close: CloseFlow,
    pub transfer_generated: bool,
    pub width: f32,
    pub height: f32,
    pub unlock_advanced: bool,
    pub editor_advanced: bool,
    pub editor_authenticators: bool,
    pub editor_show_secret: bool,
    pub generator_advanced: bool,
    pub shortcuts: bool,
    pub troubleshooting: bool,
    pub settings_section: SettingsSection,
    /// SSH agent signatures waiting for a decision.
    pub ssh_requests: Vec<pm_service::protocol::SshRequest>,
    /// Browser passkey requests waiting for the person to confirm.
    pub passkey_requests: Vec<pm_service::protocol::PasskeyRequest>,
    /// A passkey PIN is set for the unlocked vault on this device.
    pub passkey_pin: bool,
    /// A one-time notice from the service, such as a vault format upgrade.
    pub format_notice: Option<String>,
    pub notice_error: bool,
    /// The open item's notes are shown (hidden again with other secrets).
    pub notes_visible: bool,
    pub confirm_stop: bool,
    /// An item to show as soon as the vault is unlocked and its list loads.
    pub open_after_unlock: Option<usize>,
    /// Saved settings only apply after the service restarts.
    pub restart_needed: bool,
    pub vault_name: String,
    pub master_error: Option<&'static str>,
    /// The master password is shown while typing.
    pub master_visible: bool,
    /// The last unlock or create failure, shown under the password field.
    pub unlock_error: Option<String>,
    /// The operating system prefers a light theme ("Match system").
    pub system_light: bool,
    /// Strength of the new master password, scored when it changes.
    pub master_strength: Option<super::model::Strength>,
    /// A generated master passphrase shown once so it can be written down.
    pub suggested_master: Option<SecretString>,
}

/// Closing the window, from the first request to the window going away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum CloseFlow {
    #[default]
    Open,
    /// Unsaved work or a running request: ask before discarding it.
    ConfirmDiscard(iced::window::Id),
    /// Ask whether to lock the vault before closing.
    ChooseLock(iced::window::Id),
    /// Locking; the window closes when the lock succeeds. Any other outcome
    /// returns to `Open`.
    Locking(iced::window::Id),
}

impl CloseFlow {
    /// A close question is on screen.
    pub fn asking(self) -> bool {
        matches!(self, Self::ConfirmDiscard(_) | Self::ChooseLock(_))
    }
    /// Dismiss a close question; a lock already sent keeps going.
    pub fn cancel(&mut self) {
        if self.asking() {
            *self = Self::Open;
        }
    }
}

/// Public metadata only, used to identify a confirmed new save without keeping
/// its password or guessing between concurrent additions.
#[derive(Clone, Debug)]
pub(super) struct SavedItem {
    pub name: String,
    pub kind: ItemKind,
    pub previous_ids: std::collections::HashSet<usize>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            choices: std::cell::RefCell::default(),
            sort: ItemSort::default(),
            close: CloseFlow::Open,
            transfer_generated: false,
            width: 1060.0,
            height: 760.0,
            unlock_advanced: false,
            editor_advanced: false,
            editor_authenticators: false,
            editor_show_secret: false,
            generator_advanced: false,
            shortcuts: false,
            troubleshooting: false,
            settings_section: SettingsSection::default(),
            ssh_requests: Vec::new(),
            passkey_requests: Vec::new(),
            passkey_pin: false,
            format_notice: None,
            notice_error: false,
            notes_visible: false,
            confirm_stop: false,
            open_after_unlock: None,
            restart_needed: false,
            master_error: None,
            system_light: false,
            unlock_error: None,
            master_visible: false,
            master_strength: None,
            suggested_master: None,
            vault_name: "Personal vault".into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Disclosure {
    Unlock,
    Editor,
    Authenticators,
    Generator,
    Shortcuts,
    Troubleshooting,
}

impl App {
    pub(super) fn compact(&self) -> bool {
        self.ui.width < 900.0
    }

    pub(super) fn theme(&self) -> Theme {
        let appearance = match self.settings.appearance {
            Appearance::System if self.ui.system_light => Appearance::Light,
            Appearance::System => Appearance::Dark,
            chosen => chosen,
        };
        match appearance {
            Appearance::System => unreachable!("resolved above"),
            Appearance::Light => Theme::custom_with_fn(
                "Daylight",
                Palette {
                    background: Color::from_rgb8(246, 248, 252),
                    text: Color::from_rgb8(25, 35, 52),
                    primary: Color::from_rgb8(40, 80, 190),
                    success: Color::from_rgb8(22, 112, 75),
                    warning: Color::from_rgb8(140, 85, 0),
                    danger: Color::from_rgb8(178, 35, 54),
                },
                |palette| {
                    use iced::theme::palette::{Extended, Pair};
                    let mut extended = Extended::generate(palette);
                    extended.background.weak =
                        Pair::new(blend(palette.background, palette.text, 0.035), palette.text);
                    let edge = blend(palette.background, palette.text, 0.60);
                    extended.background.strong = Pair {
                        color: edge,
                        text: surface_text(edge),
                    };
                    extended
                },
            ),
            Appearance::Dark => Theme::custom_with_fn(
                "Midnight",
                Palette {
                    background: Color::from_rgb8(18, 23, 34),
                    text: Color::from_rgb8(230, 236, 247),
                    primary: Color::from_rgb8(156, 183, 255),
                    success: Color::from_rgb8(109, 216, 173),
                    warning: Color::from_rgb8(246, 199, 111),
                    danger: Color::from_rgb8(255, 150, 164),
                },
                |palette| {
                    use iced::theme::palette::{Extended, Pair};
                    let mut extended = Extended::generate(palette);
                    extended.background.weak =
                        Pair::new(blend(palette.background, palette.text, 0.035), palette.text);
                    let edge = blend(palette.background, palette.text, 0.45);
                    extended.background.strong = Pair {
                        color: edge,
                        text: surface_text(edge),
                    };
                    extended
                },
            ),
            Appearance::HighContrast => Theme::custom_with_fn(
                "High contrast",
                Palette {
                    background: Color::BLACK,
                    text: Color::WHITE,
                    primary: Color::from_rgb8(155, 220, 255),
                    success: Color::from_rgb8(140, 255, 175),
                    warning: Color::from_rgb8(255, 229, 119),
                    danger: Color::from_rgb8(255, 160, 160),
                },
                |palette| {
                    use iced::theme::palette::{Extended, Pair};
                    let mut extended = Extended::generate(palette);
                    extended.background.weak =
                        Pair::new(Color::from_rgb8(15, 15, 15), Color::WHITE);
                    extended.background.strong =
                        Pair::new(Color::from_rgb8(180, 180, 180), Color::BLACK);
                    extended
                },
            ),
        }
    }

    pub(super) fn scale_factor(&self) -> f32 {
        f32::from(self.settings.scale.clamp(100, 200)) / 100.0
    }

    pub(super) fn vault_choices(&self) -> Vec<vault_names::Choice> {
        let mut cache = self.ui.choices.borrow_mut();
        if cache.vaults == self.connection.vaults && cache.names == self.names.0 {
            return cache.choices.clone();
        }
        let labels: Vec<_> = self
            .connection
            .vaults
            .iter()
            .enumerate()
            .map(|(index, id)| self.names.label_at(id, index, self.connection.vaults.len()))
            .collect();
        let mut counts = std::collections::HashMap::new();
        for label in &labels {
            *counts.entry(label.as_str()).or_insert(0usize) += 1;
        }
        let choices: Vec<_> = self
            .connection
            .vaults
            .iter()
            .zip(&labels)
            .enumerate()
            .map(|(index, (id, label))| vault_names::Choice {
                id: id.clone(),
                label: if counts[label.as_str()] > 1 {
                    format!("{label} · {}", index + 1)
                } else {
                    label.clone()
                },
            })
            .collect();
        *cache = ChoiceCache {
            vaults: self.connection.vaults.clone(),
            names: self.names.0.clone(),
            choices: choices.clone(),
        };
        choices
    }

    pub(super) fn apply_item_changes(&mut self, changes: &pm_service::vault::ItemChanges) -> bool {
        if self.vault.loading.is_some()
            || self.vault.items_revision != Some(changes.base_revision)
            || changes.revision <= changes.base_revision
        {
            return false;
        }
        let replaced: std::collections::HashSet<_> = changes
            .removed
            .iter()
            .copied()
            .chain(changes.items.iter().map(|item| item.id))
            .collect();
        self.vault.items.retain(|item| !replaced.contains(&item.id));
        // Merge the changed items into the sorted list in one pass, rather
        // than shifting the rest of the list once per inserted item.
        let mut incoming: Vec<_> = changes
            .items
            .iter()
            .map(|item| (item.name.to_lowercase(), item))
            .collect();
        incoming.sort_by(|(a, x), (b, y)| (a, x.id).cmp(&(b, y.id)));
        let mut retained = std::mem::take(&mut self.vault.items).into_iter();
        let mut merged = Vec::with_capacity(retained.len() + incoming.len());
        for (key, item) in &incoming {
            let before = retained.as_slice().partition_point(|existing| {
                (&existing.name.to_lowercase(), existing.id) < (key, item.id)
            });
            merged.extend(retained.by_ref().take(before));
            merged.push((*item).clone());
        }
        merged.extend(retained);
        self.vault.items = merged;
        self.vault.items_epoch = next_epoch();
        self.vault.matching.get_mut().take();
        self.vault.tags.get_mut().take();
        for id in replaced {
            self.vault.search_text.get_mut().remove(&id);
        }
        self.vault_revision = Some(changes.revision);
        self.vault.items_revision = Some(changes.revision);
        true
    }

    pub(super) fn forget_tags(&mut self) {
        self.vault.tags.get_mut().take();
    }

    pub(super) fn sort_items(&mut self, sort: ItemSort) {
        if self.ui.sort != sort {
            // A reply for the previous choice is ignored, so choosing that
            // order again has to ask again.
            self.vault.order_requested = None;
        }
        self.ui.sort = sort;
        self.vault.item_page = 0;
        self.vault.matching.get_mut().take();
    }

    /// Show the list in the order of `ids`, which the service sorted by `sort`.
    pub(super) fn order_items(&mut self, sort: ItemSort, ids: impl Iterator<Item = usize>) {
        self.vault.order = Some(ListOrder {
            sort,
            ranks: ids.zip(1..).collect(),
        });
        self.vault.matching.get_mut().take();
    }

    pub(super) fn replace_items(&mut self, items: Vec<ItemSummary>) {
        self.vault.items_epoch = next_epoch();
        self.vault.matching.get_mut().take();
        self.vault.tags.get_mut().take();
        self.vault.search_text.get_mut().clear();
        self.vault.items = items;
    }

    /// Distinct tags across the loaded items (the first spelling of each,
    /// ignoring ASCII case), sorted case-insensitively. Views ask for this on
    /// every redraw, so it is computed once per change to the items.
    pub(super) fn available_tags(&self) -> std::cell::Ref<'_, Vec<String>> {
        if self.vault.tags.borrow().is_none() {
            let mut seen = std::collections::HashSet::new();
            // While the rest of the list loads, the first page's facets name every tag.
            let mut tags: Vec<String> = match &self.vault.facets {
                Some(tags) => tags.iter().collect::<Vec<_>>(),
                None => self
                    .vault
                    .items
                    .iter()
                    .flat_map(|item| &item.tags)
                    .collect(),
            }
            .into_iter()
            .filter(|tag| seen.insert(tag.to_ascii_lowercase()))
            .cloned()
            .collect();
            tags.sort_by_cached_key(|tag| tag.to_lowercase());
            *self.vault.tags.borrow_mut() = Some(tags);
        }
        std::cell::Ref::map(self.vault.tags.borrow(), |tags| tags.as_ref().unwrap())
    }

    pub(super) fn matching_items(&self) -> std::cell::Ref<'_, Vec<usize>> {
        let mut cache = self.vault.matching.borrow_mut();
        if cache.as_ref().is_none_or(|cached| {
            cached.query.as_str() != self.vault.query
                || cached.kind != self.vault.kind
                || cached.tag != self.vault.tag
                || cached.favorites_only != self.vault.favorites_only
                || cached.source_len != self.vault.items.len()
        }) {
            let query = zeroize::Zeroizing::new(self.vault.query.trim().to_lowercase());
            let finder = memchr::memmem::Finder::new(query.as_bytes());
            let mut search_text = self.vault.search_text.borrow_mut();
            // Typing more of the query only narrows the previous matches: every item
            // containing the longer text contains its prefix too. Item changes clear
            // the cache, so the previous matches index the current items.
            let candidates: Box<dyn Iterator<Item = usize> + '_> = match cache.as_ref() {
                Some(previous)
                    if previous.kind == self.vault.kind
                        && previous.tag == self.vault.tag
                        && previous.favorites_only == self.vault.favorites_only
                        && previous.source_len == self.vault.items.len()
                        && query.starts_with(previous.normalized.as_str()) =>
                {
                    Box::new(previous.indices.iter().copied())
                }
                _ => Box::new(0..self.vault.items.len()),
            };
            let mut indices: Vec<usize> =
                candidates
                    .filter(|&index| {
                        let item = &self.vault.items[index];
                        self.vault.kind.is_none_or(|kind| kind == item.kind)
                            && (!self.vault.favorites_only || item.favorite)
                            && self.vault.tag.as_ref().is_none_or(|tag| {
                                item.tags.iter().any(|t| t.eq_ignore_ascii_case(tag))
                            })
                            && (query.is_empty() || {
                                let text = search_text
                                    .entry(item.id)
                                    .or_insert_with(|| SearchText::new(item));
                                if text.revision != item.revision {
                                    *text = SearchText::new(item);
                                }
                                text.values
                                    .iter()
                                    .any(|value| finder.find(value.as_bytes()).is_some())
                            })
                    })
                    .collect();
            if let Some(order) = &self.vault.order
                && order.sort == self.ui.sort
            {
                indices.sort_by_cached_key(|&index| order.rank(self.vault.items[index].id));
            }
            self.vault.matches_epoch.set(next_epoch());
            *cache = Some(MatchingItems {
                query: zeroize::Zeroizing::new(self.vault.query.clone()),
                normalized: query,
                kind: self.vault.kind,
                tag: self.vault.tag.clone(),
                favorites_only: self.vault.favorites_only,
                source_len: self.vault.items.len(),
                indices,
            });
        }
        drop(cache);
        std::cell::Ref::map(self.vault.matching.borrow(), |cached| {
            &cached.as_ref().unwrap().indices
        })
    }
}

struct MatchingItems {
    query: zeroize::Zeroizing<String>,
    /// `query`, trimmed and lowercased as it was matched.
    normalized: zeroize::Zeroizing<String>,
    kind: Option<ItemKind>,
    tag: Option<String>,
    favorites_only: bool,
    source_len: usize,
    indices: Vec<usize>,
}

/// Item IDs are trusted local integers, so a multiplicative hash replaces SipHash
/// for the per-item search cache, which every search probes once per item.
type IdHash = std::hash::BuildHasherDefault<IdHasher>;

#[derive(Default)]
struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0.rotate_left(8) ^ u64::from(byte)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
    }
    fn write_usize(&mut self, id: usize) {
        self.0 = (id as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

struct SearchText {
    revision: u64,
    values: Vec<zeroize::Zeroizing<String>>,
}
impl SearchText {
    fn new(item: &ItemSummary) -> Self {
        Self {
            revision: item.revision,
            values: std::iter::once(item.name.as_str())
                .chain(item.username.as_deref())
                .chain(item.urls.iter().map(String::as_str))
                .chain(item.tags.iter().map(String::as_str))
                .map(|value| zeroize::Zeroizing::new(value.to_lowercase()))
                .collect(),
        }
    }
}

fn surface_text(color: Color) -> Color {
    let linear = |value: f32| {
        if value <= 0.04045 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    };
    let luminance = 0.2126 * linear(color.r) + 0.7152 * linear(color.g) + 0.0722 * linear(color.b);
    if luminance > 0.179 {
        Color::BLACK
    } else {
        Color::WHITE
    }
}

pub(super) fn blend(background: Color, foreground: Color, amount: f32) -> Color {
    Color::from_rgb(
        background.r * (1.0 - amount) + foreground.r * amount,
        background.g * (1.0 - amount) + foreground.g * amount,
        background.b * (1.0 - amount) + foreground.b * amount,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn page_windows_clamp_empty_partial_and_extreme_requests() {
        for (requested, total, index, pages, range) in [
            (8, 0, 0, 1, 0..0),
            (0, 50, 0, 1, 0..50),
            (1, 51, 1, 2, 50..51),
            (usize::MAX, 100, 1, 2, 50..100),
        ] {
            let page = Page::new(requested, total);
            assert_eq!((page.index, page.pages, page.range), (index, pages, range));
        }
        let page = Page::new(usize::MAX, usize::MAX);
        assert_eq!(page.range.end, usize::MAX);
        assert!(page.range.len() <= PAGE_SIZE);
    }

    #[test]
    fn item_deltas_preserve_unchanged_search_text_and_remove_stale_metadata() {
        let mut app = crate::gui::tests::app();
        let item = |id, name: &str| ItemSummary {
            name: name.into(),
            ..crate::gui::tests::summary(id)
        };
        app.replace_items(vec![item(1, "Alpha"), item(2, "ÉCOLE")]);
        app.vault.items_revision = Some(1);
        app.vault.query = "École".into();
        assert_eq!(&*app.matching_items(), &[1]);
        let unchanged = app.vault.search_text.borrow()[&2].values[0].as_ptr();
        let mut changed = item(1, "Zulu");
        changed.revision = 2;
        assert!(app.apply_item_changes(&pm_service::vault::ItemChanges {
            base_revision: 1,
            revision: 2,
            items: vec![changed],
            removed: vec![],
        }));
        assert_eq!(
            app.vault.search_text.borrow()[&2].values[0].as_ptr(),
            unchanged
        );
        assert!(!app.vault.search_text.borrow().contains_key(&1));
        assert_eq!(app.vault.items[app.matching_items()[0]].id, 2);
        app.vault.query = "alpha".into();
        assert!(app.matching_items().is_empty());
        app.vault.query = "zulu".into();
        assert_eq!(app.vault.items[app.matching_items()[0]].id, 1);
        assert!(app.apply_item_changes(&pm_service::vault::ItemChanges {
            base_revision: 2,
            revision: 3,
            items: vec![],
            removed: vec![2],
        }));
        assert!(!app.vault.search_text.borrow().contains_key(&2));
        app.clear_vault();
        assert!(app.vault.search_text.borrow().is_empty());
    }
    #[test]
    fn several_changed_items_merge_into_name_order() {
        let mut app = crate::gui::tests::app();
        let item = |id, name: &str| ItemSummary {
            revision: 2,
            name: name.into(),
            ..crate::gui::tests::summary(id)
        };
        app.replace_items(vec![item(1, "bravo"), item(2, "delta"), item(3, "Foxtrot")]);
        app.vault.items_revision = Some(1);
        assert!(app.apply_item_changes(&pm_service::vault::ItemChanges {
            base_revision: 1,
            revision: 2,
            // Unsorted, replacing one item, and tying another on name.
            items: vec![
                item(7, "golf"),
                item(2, "Alpha"),
                item(6, "Echo"),
                item(4, "Charlie"),
                item(5, "BRAVO"),
            ],
            removed: vec![3],
        }));
        let order: Vec<_> = app.vault.items.iter().map(|item| item.id).collect();
        assert_eq!(order, [2, 1, 5, 4, 6, 7]);
    }
    #[test]
    fn cached_matches_follow_search_kind_refresh_and_lock() {
        let mut app = crate::gui::tests::app();
        let summary = |name: &str, kind| ItemSummary {
            name: name.into(),
            kind,
            urls: vec!["https://école.example".into()],
            ..crate::gui::tests::summary(1)
        };
        app.replace_items(vec![summary("ÉCOLE", ItemKind::Login)]);
        let _ = app.update(Message::Search(" École ".into()));
        assert_eq!(&*app.matching_items(), &[0]);
        let _ = app.update(Message::FilterKind(Some(ItemKind::Identity)));
        assert!(app.matching_items().is_empty());
        let _ = app.update(Message::FilterKind(None));
        assert_eq!(&*app.matching_items(), &[0]);
        app.replace_items(vec![summary("other", ItemKind::Identity)]);
        let _ = app.update(Message::Search("other".into()));
        assert_eq!(&*app.matching_items(), &[0]);
        app.replace_items(vec![summary("different", ItemKind::Identity)]);
        assert!(app.matching_items().is_empty());
        app.clear_vault();
        assert!(app.matching_items().is_empty());
    }
    #[test]
    fn tag_choices_are_deduplicated_sorted_and_follow_item_changes() {
        let mut app = crate::gui::tests::app();
        let item = |id, revision, tags: &[&str]| ItemSummary {
            tags: tags.iter().map(|tag| (*tag).into()).collect(),
            revision,
            name: format!("item {id}"),
            ..crate::gui::tests::summary(id)
        };
        app.replace_items(vec![
            item(1, 1, &["work", "Bank"]),
            item(2, 1, &["WORK", "école"]),
        ]);
        app.vault.items_revision = Some(1);
        // First spelling wins; the order ignores case.
        assert_eq!(*app.available_tags(), ["Bank", "work", "école"]);
        assert!(app.apply_item_changes(&pm_service::vault::ItemChanges {
            base_revision: 1,
            revision: 2,
            items: vec![item(1, 2, &["Archive"])],
            removed: vec![],
        }));
        assert_eq!(*app.available_tags(), ["Archive", "WORK", "école"]);
        app.clear_vault();
        assert!(app.available_tags().is_empty());
    }
    fn luminance(color: Color) -> f32 {
        let channel = |value: f32| {
            if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
    }
    #[test]
    fn themes_keep_body_and_action_text_readable() {
        let mut app = crate::gui::tests::app();
        for appearance in [
            Appearance::Dark,
            Appearance::Light,
            Appearance::HighContrast,
        ] {
            app.settings.appearance = appearance;
            let theme = app.theme();
            let palette = theme.extended_palette();
            let border = luminance(palette.background.strong.color);
            let panel = luminance(palette.background.weak.color);
            let border_ratio = (border.max(panel) + 0.05) / (border.min(panel) + 0.05);
            assert!(
                border_ratio >= 3.0,
                "{appearance:?}: control boundary contrast {border_ratio}"
            );
            for pair in [
                palette.background.base,
                palette.background.weak,
                palette.background.strong,
                palette.primary.base,
                palette.danger.base,
            ] {
                let a = luminance(pair.color);
                let b = luminance(pair.text);
                let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(ratio >= 4.5, "{appearance:?}: text contrast {ratio}");
            }
        }
    }
}
