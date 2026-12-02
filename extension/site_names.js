// How extension pages name a site, and the one "Never for this site" list that
// the save prompt writes and the popup edits.

// "https://example.com:8443" → "example.com:8443"; anything unparsable → fallback.
function hostOf(origin, fallback = "this site") {
    try {
        return new URL(origin).host || fallback;
    } catch (_) {
        return fallback;
    }
}

// Origins where saving is off, stored under NEVER_SAVE_KEY in local storage.
const NEVER_SAVE_KEY = "pmNeverSave";
const NEVER_SAVE_LIMIT = 500;
function neverSaveSites(value) {
    return Array.isArray(value) ? value.filter(site => typeof site === "string" && site) : [];
}
function withNeverSave(sites, origin) {
    return sites.includes(origin) ? sites : [...sites, origin].slice(-NEVER_SAVE_LIMIT);
}

module.exports = { hostOf, NEVER_SAVE_KEY, neverSaveSites, withNeverSave };
