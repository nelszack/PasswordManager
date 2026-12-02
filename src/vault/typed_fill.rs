//! Payment-card and identity autofill for platforms that describe form fields
//! with text (Android autofill hints, HTML `autocomplete` tokens, view IDs, and
//! labels). The role tables and guesses are shared with the browser extension
//! (`pm_contracts::autofill`), and fill values are computed here for both.
use super::*;
use pm_contracts::autofill::{
    CARD_GUESSES, CARD_ROLES, CONTACT_ROLES, IDENTITY_CONTEXT_ROLES, IDENTITY_GUESSES,
    LOGIN_TOKENS, aliases, infer, login_role, normalize,
};

/// Android `View.AUTOFILL_HINT_*` and androidx `HintConstants` values, lowercased.
const ANDROID_HINTS: &[(&str, &str)] = &[
    ("creditcardnumber", "cc-number"),
    ("creditcardexpirationdate", "cc-exp"),
    ("creditcardexpirationmonth", "cc-exp-month"),
    ("creditcardexpirationyear", "cc-exp-year"),
    ("creditcardsecuritycode", "cc-csc"),
    ("personname", "name"),
    ("persongivenname", "given-name"),
    ("personmiddlename", "additional-name"),
    ("personfamilyname", "family-name"),
    ("personnameprefix", "honorific-prefix"),
    ("personnamesuffix", "honorific-suffix"),
    ("emailaddress", "email"),
    ("phone", "tel"),
    ("phonenumber", "tel"),
    ("phonenational", "tel"),
    ("postaladdress", "street-address"),
    ("streetaddress", "address-line1"),
    ("extendedaddress", "address-line2"),
    ("addresslocality", "address-level2"),
    ("addressregion", "address-level1"),
    ("addresscountry", "country"),
    ("postalcode", "postal-code"),
];

/// One field's role and the kind of item that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct FieldRole {
    pub kind: ItemKind,
    pub role: &'static str,
}

fn role_of(description: &str) -> Option<FieldRole> {
    let tokens: Vec<String> = description
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    // Explicit roles override guesses from names and labels.
    for token in &tokens {
        if LOGIN_TOKENS.contains(&token.as_str()) {
            return None;
        }
        let token = token.as_str();
        if let Some(role) = CARD_ROLES.iter().find(|r| **r == token) {
            return Some(FieldRole {
                kind: ItemKind::PaymentCard,
                role,
            });
        }
        if let Some(role) = IDENTITY_CONTEXT_ROLES
            .iter()
            .chain(CONTACT_ROLES)
            .find(|r| **r == token)
        {
            return Some(FieldRole {
                kind: ItemKind::Identity,
                role,
            });
        }
        let hint = normalize(token);
        if let Some((_, role)) = ANDROID_HINTS.iter().find(|(known, _)| *known == hint) {
            let kind = if role.starts_with("cc-") {
                ItemKind::PaymentCard
            } else {
                ItemKind::Identity
            };
            return Some(FieldRole { kind, role });
        }
    }
    if matches!(
        login_role(description, false),
        Some("one-time-code" | "new-password" | "current-password")
    ) {
        return None;
    }
    let normalized = normalize(description);
    if let Some(role) = infer(CARD_GUESSES, &normalized) {
        return Some(FieldRole {
            kind: ItemKind::PaymentCard,
            role,
        });
    }
    infer(IDENTITY_GUESSES, &normalized).map(|role| FieldRole {
        kind: ItemKind::Identity,
        role,
    })
}

/// Roles for each described field. Email and phone fields count as identity
/// fields only beside a name or address field, as they are common on login and
/// search forms.
pub(crate) fn classify(descriptions: &[String]) -> Vec<Option<FieldRole>> {
    let mut roles: Vec<_> = descriptions.iter().map(|d| role_of(d)).collect();
    let context = roles
        .iter()
        .flatten()
        .any(|r| IDENTITY_CONTEXT_ROLES.contains(&r.role));
    if !context {
        for role in &mut roles {
            if role.is_some_and(|r| CONTACT_ROLES.contains(&r.role)) {
                *role = None;
            }
        }
    }
    roles
}

/// `MM/YY`, `MM/YYYY`, `MM-YY`, or `MMYY` split into month and year.
fn split_expiry(value: &str) -> Option<(String, String)> {
    let digits: Vec<&str> = value
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .collect();
    let (month, year) = match digits.as_slice() {
        [month, year] => ((*month).to_owned(), (*year).to_owned()),
        [compact] if compact.len() == 4 => (compact[..2].to_owned(), compact[2..].to_owned()),
        _ => return None,
    };
    let number: u8 = month.parse().ok()?;
    ((1..=12).contains(&number) && matches!(year.len(), 2 | 4))
        .then(|| (format!("{number:02}"), year))
}

impl Item {
    fn typed_field(&self, role: &str) -> Option<&SecretString> {
        let accepted: Vec<String> = aliases(role).iter().map(|a| normalize(a)).collect();
        self.metadata
            .custom_fields
            .iter()
            .filter(|f| !item_rules::is_reserved_field(&f.name))
            .find(|f| accepted.contains(&normalize(&f.name)))
            .map(|f| &f.value)
            .filter(|value| !value.is_empty())
    }

    fn typed_value(&self, role: &str) -> Option<String> {
        if role == "cc-number" {
            return (!self.entry.password.is_empty())
                .then(|| self.entry.password.expose().to_owned());
        }
        if let Some(value) = self.typed_field(role) {
            return Some(value.expose().to_owned());
        }
        // The owner field holds a name ("Cardholder", "Full name"), though
        // some people store an email address there; fill it where it fits.
        let username = || self.entry.username.clone().filter(|u| !u.is_empty());
        let email_like = |u: &String| u.contains('@');
        match role {
            "cc-name" | "name" => username().filter(|u| !email_like(u)),
            "email" => username().filter(email_like),
            "cc-exp-month" | "cc-exp-year" => {
                let (month, year) = split_expiry(self.typed_field("cc-exp")?.expose())?;
                Some(if role == "cc-exp-month" { month } else { year })
            }
            "given-name" | "family-name" => {
                let full = self
                    .typed_field("name")
                    .map(|v| v.expose().to_owned())
                    .or_else(|| username().filter(|u| !email_like(u)))?;
                let words: Vec<&str> = full.split_whitespace().collect();
                (words.len() >= 2).then(|| {
                    if role == "given-name" {
                        words[0].to_owned()
                    } else {
                        words[words.len() - 1].to_owned()
                    }
                })
            }
            _ => None,
        }
    }
}

impl Item {
    /// Every value this card or identity can fill, by role. The browser
    /// extension receives these instead of the item's raw custom fields.
    pub(super) fn fill_values(&self) -> BTreeMap<String, SecretString> {
        let roles: Vec<&str> = match self.metadata.kind {
            ItemKind::PaymentCard => CARD_ROLES.to_vec(),
            ItemKind::Identity => IDENTITY_CONTEXT_ROLES
                .iter()
                .chain(CONTACT_ROLES)
                .copied()
                .collect(),
            _ => vec![],
        };
        roles
            .into_iter()
            .filter_map(|role| Some((role.to_owned(), self.typed_value(role)?.into())))
            .collect()
    }
}

impl Vault {
    /// Values for the requested roles from one card or identity. Only roles the
    /// item can fill are returned; unknown roles are ignored.
    pub(crate) fn typed_fill_values(
        &self,
        id: usize,
        kind: ItemKind,
        roles: &[String],
    ) -> Result<BTreeMap<String, SecretString>, VaultError> {
        let item = self
            .item(id)
            .filter(|item| item.active() && item.metadata.kind == kind)
            .filter(|_| matches!(kind, ItemKind::PaymentCard | ItemKind::Identity))
            .ok_or_else(|| VaultError::NotFound("card or identity not found".into()))?;
        Ok(roles
            .iter()
            .filter_map(|role| Some((role.clone(), item.typed_value(role)?.into())))
            .collect())
    }

    /// Cards or identities a person can choose from; no secret values.
    pub(crate) fn typed_fill_choices(&self, kind: ItemKind) -> Vec<ItemSummary> {
        self.active_items()
            .filter(|item| item.metadata.kind == kind)
            .filter(|_| matches!(kind, ItemKind::PaymentCard | ItemKind::Identity))
            .map(|item| self.summary(item))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(fields: &[&str]) -> Vec<Option<&'static str>> {
        classify(&fields.iter().map(|f| (*f).to_owned()).collect::<Vec<_>>())
            .into_iter()
            .map(|r| r.map(|r| r.role))
            .collect()
    }

    #[test]
    fn fields_are_classified_from_hints_tokens_and_labels() {
        assert_eq!(
            roles(&[
                "creditCardNumber",
                "cc-exp",
                "cardholder_name",
                "card_cvv",
                "expiry month",
                "input exp_year",
                "username",
                "searchbox",
            ]),
            [
                Some("cc-number"),
                Some("cc-exp"),
                Some("cc-name"),
                Some("cc-csc"),
                Some("cc-exp-month"),
                Some("cc-exp-year"),
                None,
                None,
            ]
        );
        assert_eq!(
            roles(&[
                "personGivenName",
                "family_name",
                "postalCode",
                "emailAddress",
                "phone"
            ]),
            [
                Some("given-name"),
                Some("family-name"),
                Some("postal-code"),
                Some("email"),
                Some("tel"),
            ]
        );
        assert_eq!(
            roles(&[
                "Security code",
                "verification code email",
                "mfa",
                "new password"
            ]),
            [None, None, None, None]
        );
        assert_eq!(roles(&["Card security code"]), [Some("cc-csc")]);
        // Without a name or address field, email and phone stay unclassified.
        assert_eq!(roles(&["emailAddress", "tel"]), [None, None]);
        // An explicit login token wins over a guess from its label.
        assert_eq!(roles(&["username email"]), [None]);
        let card = classify(&["cc-number".into()])[0].unwrap();
        assert_eq!(card.kind, ItemKind::PaymentCard);
    }

    #[test]
    fn values_come_from_items_with_derived_expiry_and_names() {
        let mut vault = Vault::memory();
        let mut key = VaultCredentials::default();
        let field = |name: &str, value: &str| CustomField {
            name: name.into(),
            value: value.into(),
            secret: false,
        };
        for (name, kind, username, secret, fields) in [
            (
                "Visa",
                ItemKind::PaymentCard,
                "Alex Q Example",
                "4111111111111111",
                vec![field("Expiry", "9/2030"), field("Security code", "123")],
            ),
            (
                "Home",
                ItemKind::Identity,
                "Alex Example",
                "",
                vec![field("Email", "alex@example.com"), field("ZIP", "12345")],
            ),
        ] {
            vault
                .add_typed_entry(
                    TypedEntry {
                        entry: PasswordEntry {
                            name: name.into(),
                            username: Some(username.into()),
                            password: secret.into(),
                            url: None,
                            notes: None,
                            copy: false,
                        },
                        kind,
                        additional_urls: vec![],
                        custom_fields: fields,
                        tags: vec![],
                        favorite: false,
                    },
                    &mut key,
                )
                .unwrap();
        }
        let request = |id, kind, roles: &[&str]| {
            vault
                .typed_fill_values(
                    id,
                    kind,
                    &roles.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>(),
                )
                .map(|values| {
                    values
                        .into_iter()
                        .map(|(role, value)| (role, value.expose_owned()))
                        .collect::<Vec<_>>()
                })
        };
        assert_eq!(
            request(
                1,
                ItemKind::PaymentCard,
                &[
                    "cc-number",
                    "cc-name",
                    "cc-exp-month",
                    "cc-exp-year",
                    "cc-csc",
                    "cc-type"
                ]
            )
            .unwrap(),
            [
                ("cc-csc".into(), "123".into()),
                ("cc-exp-month".into(), "09".into()),
                ("cc-exp-year".into(), "2030".into()),
                ("cc-name".into(), "Alex Q Example".into()),
                ("cc-number".into(), "4111111111111111".into()),
            ]
        );
        assert_eq!(
            request(
                2,
                ItemKind::Identity,
                &["given-name", "family-name", "email", "postal-code", "tel"]
            )
            .unwrap(),
            [
                ("email".into(), "alex@example.com".into()),
                ("family-name".into(), "Example".into()),
                ("given-name".into(), "Alex".into()),
                ("postal-code".into(), "12345".into()),
            ]
        );
        // The requested kind must match, and logins are never offered.
        assert!(request(1, ItemKind::Identity, &["name"]).is_err());
        assert!(request(99, ItemKind::PaymentCard, &["cc-number"]).is_err());
        assert_eq!(vault.typed_fill_choices(ItemKind::PaymentCard).len(), 1);
        assert!(vault.typed_fill_choices(ItemKind::Login).is_empty());
        // An email stored as the owner fills email fields, not name fields.
        vault.item_mut(2).unwrap().entry.username = Some("alex@example.com".into());
        vault.item_mut(2).unwrap().metadata.custom_fields.clear();
        let roles = ["name", "given-name", "email"].map(String::from);
        let values = vault
            .typed_fill_values(2, ItemKind::Identity, &roles)
            .unwrap();
        assert_eq!(values.keys().collect::<Vec<_>>(), ["email"]);
        assert_eq!(values["email"], "alex@example.com");
        // The browser receives every value the item can fill, keyed by role.
        let values = vault.item(1).unwrap().fill_values();
        assert_eq!(values["cc-exp-month"], "09");
        assert!(!values.contains_key("email"));
        for (value, expected) in [
            ("09/30", Some(("09", "30"))),
            ("1-2031", Some(("01", "2031"))),
            ("0928", Some(("09", "28"))),
            ("13/30", None),
            ("soon", None),
        ] {
            assert_eq!(
                split_expiry(value),
                expected.map(|(m, y)| (m.to_owned(), y.to_owned())),
                "{value}"
            );
        }
    }
}
