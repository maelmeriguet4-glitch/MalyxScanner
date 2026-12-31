//! Every text of the window, in each language.
//!
//! A text that is missing in one language prevents the program from being
//! compiled.

use std::collections::HashMap;

use malyx_core::{Evidence, Gap, Signature, Verdict, printable};
use malyx_service::{QuarantineError, UpdateProblem};
use malyx_update::date;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Language {
    English,
    French,
}

impl Language {
    pub(crate) const ALL: [Self; 2] = [Self::English, Self::French];

    /// The one that was chosen, or the one of the computer. `chosen` is what
    /// [`Self::code`] gives.
    pub(crate) fn find(chosen: Option<&str>, computer: Option<&str>) -> Self {
        let named = |text: &str| {
            let all = Self::ALL.into_iter();
            all.into_iter().find(|one| text.starts_with(one.code()))
        };
        let language = chosen.and_then(named).or_else(|| computer.and_then(named));
        language.unwrap_or(Self::English)
    }

    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::French => "fr",
        }
    }

    /// In this language itself, so that anyone finds their own.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::English => "English",
            Self::French => "Français",
        }
    }

    pub(crate) fn texts(self) -> &'static Texts {
        match self {
            Self::English => &ENGLISH,
            Self::French => &FRENCH,
        }
    }
}

macro_rules! texts {
    ($($name:ident: $english:literal, $french:literal;)*) => {
        /// The texts that never change.
        pub(crate) struct Texts {
            $(pub(crate) $name: &'static str,)*
        }

        const ENGLISH: Texts = Texts { $($name: $english,)* };
        const FRENCH: Texts = Texts { $($name: $french,)* };

        #[cfg(test)]
        const ALL: &[(&str, &str, &str)] = &[$((stringify!($name), $english, $french),)*];
    };
}

texts! {
    scan: "Scan", "Analyse";
    protection: "Protection", "Protection";
    history: "History", "Historique";
    quarantine: "Quarantine", "Quarantaine";
    settings: "Settings", "Réglages";
    protected: "Protection is on", "Protection active";
    not_protected: "Protection is off", "Protection arrêtée";
    protection_starts: "Protection is starting", "Protection en démarrage";
    protection_fails: "Protection has a problem", "Problème de protection";
    only_scans: "Malyx only scans what you give it.", "Malyx analyse seulement ce que vous lui donnez.";
    one_moment: "One moment…", "Un instant…";
    see_protection: "The Protection page says why.", "La page Protection dit pourquoi.";

    drop_here: "Drop files or folders here", "Déposez des fichiers ou des dossiers ici";
    drop_now: "Drop them to scan them", "Lâchez pour les analyser";
    stays_here: "Nothing is sent anywhere: everything happens on this computer.", "Rien n'est envoyé : tout se passe sur cet ordinateur.";
    choose_files: "Choose files", "Choisir des fichiers";
    choose_folder: "Choose a folder", "Choisir un dossier";
    stop: "Stop", "Arrêter";
    stopping: "Stops after this file…", "Arrêt après ce fichier…";
    preparing: "Preparing the scan…", "Préparation de l'analyse…";
    scanning: "Scanning…", "Analyse en cours…";
    finished: "Finished", "Terminé";
    stopped: "Stopped before the end", "Arrêtée avant la fin";
    cannot_scan: "The scan cannot start.", "L'analyse ne peut pas démarrer.";
    nothing_scanned: "There was no file to scan.", "Il n'y avait aucun fichier à analyser.";
    no_guarantee: "No tool can promise that a file is safe: this only says that nothing known was found.", "Aucun outil ne peut promettre qu'un fichier est sûr : cela dit seulement que rien de connu n'a été trouvé.";

    malicious: "Malicious", "Malveillant";
    needs_review: "To check", "À vérifier";
    incomplete: "Incomplete", "Incomplet";
    no_threat_found: "No threat found", "Aucune menace trouvée";
    malicious_means: "Do not open it. Put it in quarantine.", "Ne l'ouvrez pas. Mettez-le en quarantaine.";
    needs_review_means: "This is unusual, but it also exists in normal files. Do you know where it comes from? If not, do not open it.", "C'est inhabituel, mais cela existe aussi dans des fichiers normaux. Savez-vous d'où il vient ? Sinon, ne l'ouvrez pas.";
    incomplete_means: "Nothing was found, but part of it could not be read:", "Rien n'a été trouvé, mais une partie n'a pas pu être lue :";
    no_threat_means: "The whole file was read, and nothing known was found.", "Tout le fichier a été lu, et rien de connu n'a été trouvé.";
    not_analysed: "Not analysed:", "Non analysé :";
    details: "Details", "Détails";
    kind: "Kind", "Type";
    signature: "Signature", "Signature";
    fingerprint: "SHA-256", "SHA-256";
    copy: "Copy", "Copier";
    show_in_folder: "Show in folder", "Voir dans le dossier";

    put_in_quarantine: "Put in quarantine", "Mettre en quarantaine";
    in_progress: "In progress…", "En cours…";
    is_in_quarantine: "In quarantine", "En quarantaine";
    name_remains: "It is in quarantine, but a file with the same name is there again. Scan it too.", "Il est en quarantaine, mais un fichier du même nom est de nouveau là. Analysez-le aussi.";
    others_remain: "It is in quarantine, but the same file has other names in other folders. Scan the whole disk.", "Il est en quarantaine, mais le même fichier porte d'autres noms dans d'autres dossiers. Analysez tout le disque.";

    watch_means: "Malyx scans what arrives in these folders, even when this window is closed, and starts with the computer.", "Malyx analyse ce qui arrive dans ces dossiers, même quand cette fenêtre est fermée, et démarre avec l'ordinateur.";
    turn_on: "Turn on", "Activer";
    turn_off: "Turn off", "Désactiver";
    folders: "Watched folders", "Dossiers surveillés";
    add_folder: "Add a folder", "Ajouter un dossier";
    remove: "Remove", "Retirer";
    watched: "Watched", "Surveillé";
    not_watched: "Not watched for now", "Pas surveillé pour l'instant";
    paused: "Waits until protection is on", "En attente de la protection";
    blocking: "Blocking", "Blocage";
    hold: "New files cannot start before the end of their scan", "Les nouveaux fichiers ne démarrent pas avant la fin de leur analyse";
    hold_on_windows: "If you open a new program too early, Windows says that you do not have the permission: try again a few seconds later. Scripts cannot be blocked, so they are scanned as soon as they arrive.", "Si vous ouvrez un nouveau programme trop tôt, Windows dit que vous n'avez pas l'autorisation : réessayez quelques secondes plus tard. Les scripts ne peuvent pas être bloqués : ils sont donc analysés dès leur arrivée.";
    hold_on_linux: "A new program waits for a moment before it starts. A malicious one never starts.", "Un nouveau programme attend un instant avant de démarrer. S'il est malveillant, il ne démarre pas.";
    held: "Watched, and nothing new starts before its scan", "Surveillé, et rien de nouveau ne démarre avant son analyse";
    not_held: "Watched, but new files can start before their scan", "Surveillé, mais les nouveaux fichiers peuvent démarrer avant leur analyse";
    no_service: "(the service malyx-guard is missing: it comes with the packages for Fedora and Debian)", "(il manque le service malyx-guard, fourni par les paquets pour Fedora et Debian)";
    slow: "Watched, but with a delay of a few seconds", "Surveillé, mais avec quelques secondes de retard";
    no_folder: "No folder is watched yet. Add one, such as your downloads.", "Aucun dossier n'est encore surveillé. Ajoutez-en un, comme vos téléchargements.";
    automatic: "Put malicious files in quarantine by itself", "Mettre tout seul les fichiers malveillants en quarantaine";
    automatic_means: "Only with a proof, and never the files of the system. You can always get a file back.", "Seulement avec une preuve, et jamais les fichiers du système. Vous pouvez toujours récupérer un fichier.";
    already_there: "Files that were there before are not scanned: use the Scan page for them.", "Les fichiers déjà présents ne sont pas analysés : utilisez la page Analyse.";

    history_empty: "Nothing found so far.", "Rien trouvé pour l'instant.";
    history_means: "What was found in the watched folders appears here.", "Ce qui est trouvé dans les dossiers surveillés apparaît ici.";
    still_there: "Still in its folder", "Toujours dans son dossier";
    see_quarantine: "Show the quarantine", "Voir la quarantaine";
    scan_again: "Scan it again", "L'analyser de nouveau";
    gone: "No longer in its folder", "Plus dans son dossier";

    quarantine_empty: "The quarantine is empty.", "La quarantaine est vide.";
    quarantine_means: "Files in quarantine can no longer be opened by mistake. They stay on this computer.", "Les fichiers en quarantaine ne peuvent plus être ouverts par erreur. Ils restent sur cet ordinateur.";
    restore: "Restore", "Restaurer";
    destroy: "Destroy", "Détruire";
    cancel: "Cancel", "Annuler";
    restore_title: "Restore this file?", "Restaurer ce fichier ?";
    restore_malicious: "It was found malicious. If you open it, it can damage this computer or steal your data. Only do this if you are sure that it is a mistake.", "Il a été reconnu malveillant. Si vous l'ouvrez, il peut abîmer cet ordinateur ou voler vos données. Faites-le seulement si vous êtes sûr que c'est une erreur.";
    restore_other: "It goes back to its folder, and will not be put in quarantine by itself again.", "Il retourne dans son dossier, et ne sera plus mis en quarantaine tout seul.";
    destroy_title: "Destroy this file?", "Détruire ce fichier ?";
    destroy_means: "It is removed for good. Nobody can get it back.", "Il est supprimé pour toujours. Personne ne pourra le récupérer.";
    damaged_copy: "This copy cannot be read", "Cette copie ne peut pas être lue";
    you_chose: "You put it there yourself.", "Vous l'avez mis vous-même.";

    detections: "Known malware", "Malwares connus";
    no_list: "Malyx does not have the list of known malware yet.", "Malyx n'a pas encore la liste des malwares connus.";
    no_list_means: "Without this list, only suspicious behaviours are found. The download is about 12 MB, and nothing about you is sent.", "Sans cette liste, seuls les comportements suspects sont trouvés. Le téléchargement fait environ 12 Mo, et rien sur vous n'est envoyé.";
    install_list: "Download the list", "Télécharger la liste";
    update: "Update", "Mettre à jour";
    update_from_file: "Use a file", "Utiliser un fichier";
    updating: "Downloading and checking…", "Téléchargement et vérification…";
    up_to_date: "You already have the last update.", "Vous avez déjà la dernière mise à jour.";
    updated: "The update is installed.", "La mise à jour est installée.";
    language: "Language", "Langue";
    theme: "Colours", "Couleurs";
    theme_system: "Like the computer", "Comme l'ordinateur";
    theme_light: "Light", "Claires";
    theme_dark: "Dark", "Sombres";
    about: "About", "À propos";
    about_means: "Malyx is free and open source, under the Apache 2.0 licence. It never sends your files, and only uses the network when you ask for an update.", "Malyx est gratuit et son code est ouvert, sous licence Apache 2.0. Il n'envoie jamais vos fichiers, et n'utilise le réseau que quand vous demandez une mise à jour.";
    letters: "Letters: Atkinson Hyperlegible Next, made by the Braille Institute so that none looks like another, under the SIL Open Font License 1.1.", "Lettres : Atkinson Hyperlegible Next, dessinées par le Braille Institute pour qu'aucune ne ressemble à une autre, sous licence SIL Open Font License 1.1.";

    no_dialog: "The program that chooses files is missing: install zenity or kdialog, or drop the files in this window.", "Le programme qui choisit les fichiers manque : installez zenity ou kdialog, ou déposez les fichiers dans cette fenêtre.";
    settings_damaged: "Your settings could not be read. The first ones are used, and nothing is watched.", "Vos réglages n'ont pas pu être lus. Ceux du début sont utilisés, et rien n'est surveillé.";
    settings_not_saved: "Your choice could not be saved:", "Votre choix n'a pas pu être enregistré :";
    login_failed: "Malyx will not start with the computer:", "Malyx ne démarrera pas avec l'ordinateur :";
    close: "Close", "Fermer";
}

/// Separates thousands, as is usual in each language.
pub(crate) fn number(language: Language, number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(match language {
                Language::English => ',',
                Language::French => '\u{A0}',
            });
        }
        text.push(digit);
    }
    text
}

pub(crate) fn files(language: Language, count: u64) -> String {
    let number = number(language, count);
    match (language, count) {
        (Language::English, 1) => "1 file".into(),
        (Language::English, _) => format!("{number} files"),
        (Language::French, 0 | 1) => format!("{number} fichier"),
        (Language::French, _) => format!("{number} fichiers"),
    }
}

pub(crate) fn and_others(language: Language, count: u64) -> String {
    let files = files(language, count);
    match language {
        Language::English => format!("And {files} more."),
        Language::French => format!("Et {files} de plus."),
    }
}

/// What the background watch does.
pub(crate) fn watching(language: Language, folders: &[std::path::PathBuf]) -> String {
    let what = match (language, folders) {
        (_, [folder]) => {
            let name = folder.file_name().unwrap_or(folder.as_os_str());
            printable(&name.to_string_lossy())
        }
        (Language::English, _) => format!("{} folders", folders.len()),
        (Language::French, _) => format!("{} dossiers", folders.len()),
    };
    match language {
        Language::English => format!("Malyx watches {what}."),
        Language::French => format!("Malyx surveille {what}."),
    }
}

/// Such as `Malicious: 3`.
pub(crate) fn count(language: Language, name: &str, count: u64) -> String {
    let count = number(language, count);
    match language {
        Language::English => format!("{name}: {count}"),
        Language::French => format!("{name}\u{A0}: {count}"),
    }
}

pub(crate) fn size(language: Language, bytes: u64) -> String {
    let units = match language {
        Language::English => ["bytes", "kB", "MB", "GB"],
        Language::French => ["octets", "Ko", "Mo", "Go"],
    };
    let mut value = bytes;
    let mut unit = 0;
    while value >= 10_000 && unit + 1 < units.len() {
        value /= 1_000;
        unit += 1;
    }
    format!("{} {}", number(language, value), units[unit])
}

/// How long ago, or the day if it is far.
pub(crate) fn when(language: Language, seconds: u64, now: u64) -> String {
    let age = now.saturating_sub(seconds);
    let (count, english, french) = match age {
        0..60 => {
            return match language {
                Language::English => "just now".into(),
                Language::French => "à l'instant".into(),
            };
        }
        60..3_600 => (age / 60, "minute", "minute"),
        3_600..86_400 => (age / 3_600, "hour", "heure"),
        86_400..604_800 => (age / 86_400, "day", "jour"),
        _ => return date(seconds),
    };
    let s = if count > 1 { "s" } else { "" };
    match language {
        Language::English => format!("{count} {english}{s} ago"),
        Language::French => format!("il y a {count} {french}{s}"),
    }
}

pub(crate) fn verdict(texts: &Texts, verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Malicious => texts.malicious,
        Verdict::NeedsReview => texts.needs_review,
        Verdict::Incomplete => texts.incomplete,
        Verdict::NoThreatFound => texts.no_threat_found,
    }
}

pub(crate) fn list(language: Language, rules: usize, known: usize, created: Option<u64>) -> String {
    let (rules, known) = (
        number(language, rules as u64),
        number(language, known as u64),
    );
    let day = created.map(date);
    match (language, day) {
        (Language::English, Some(day)) => {
            format!("{known} known malware and {rules} rules, updated on {day}.")
        }
        (Language::English, None) => format!("{rules} rules, and no known malware."),
        (Language::French, Some(day)) => {
            format!("{known} malwares connus et {rules} règles, mis à jour le {day}.")
        }
        (Language::French, None) => format!("{rules} règles, et aucun malware connu."),
    }
}

pub(crate) fn old_list(language: Language, days: u64) -> String {
    match language {
        Language::English => format!("This list is {days} days old."),
        Language::French => format!("Cette liste a {days} jours."),
    }
}

pub(crate) fn restored(language: Language, path: &str) -> String {
    match language {
        Language::English => format!("Restored: {path}"),
        Language::French => format!("Restauré : {path}"),
    }
}

/// What was found, explained. `rules` are the explanations of the rules in this
/// language.
pub(crate) fn evidence(
    language: Language,
    evidence: &Evidence,
    rules: &HashMap<String, String>,
) -> String {
    let text = match language {
        Language::English => None,
        Language::French => rules
            .get(&evidence.id)
            .cloned()
            .or_else(|| french_evidence(evidence)),
    };
    let text = printable(text.as_deref().unwrap_or(&evidence.summary));
    let text = if text.ends_with(['.', '!', '?', ')']) {
        text
    } else {
        text + "."
    };
    match &evidence.inside {
        None => text,
        Some(inside) => {
            let inside = printable(inside);
            match language {
                Language::English => format!("{text} (inside: {inside})"),
                Language::French => format!("{text} (à l'intérieur : {inside})"),
            }
        }
    }
}

/// `None` for something that this version does not know.
fn french_evidence(evidence: &Evidence) -> Option<String> {
    let text = match evidence.id.as_str() {
        "malyx/altered-signature" => {
            "Ce programme a été modifié après avoir été signé par son éditeur"
        }
        "malyx/disguised-program" => {
            "Son nom est celui d'un document ou d'une image, mais c'est un programme"
        }
        "malyx/double-extension" => {
            "Son nom imite celui d'un document, mais l'ouvrir lance un programme ou un script"
        }
        "malyx/reversed-name" => {
            "Son nom contient des caractères invisibles qui changent l'ordre de ses lettres"
        }
        "malyx/program-in-document" => "Ce document contient un programme",
        "malyx/program-in-script" => {
            "Ce texte contient un programme, écrit avec des lettres et des chiffres"
        }
        "malyx/hidden-command" => "Ce script cache une commande",
        "malyx/known-malware" => {
            // Followed by its name, if the list gives one.
            let name = evidence.summary.strip_prefix("Known malware");
            return Some(match name {
                Some(name) => format!("Malware connu{}", name.replacen(": ", " : ", 1)),
                None => "Présent dans la liste que vous avez donnée".into(),
            });
        }
        _ => return None,
    };
    Some(text.into())
}

pub(crate) fn gap(language: Language, gap: &Gap) -> String {
    if language == Language::English {
        return gap.to_string();
    }
    match gap {
        Gap::Unreadable { reason } => {
            format!("le fichier n'a pas pu être lu ({}).", printable(reason))
        }
        Gap::NotARegularFile => "ce n'est pas un fichier ordinaire.".into(),
        Gap::NoRulesLoaded => "aucune règle de détection n'est chargée.".into(),
        Gap::TimedOut { limit_seconds } => {
            format!("les règles n'ont pas fini en {limit_seconds} s.")
        }
        Gap::EngineFailed { reason } => format!("le moteur a échoué ({}).", printable(reason)),
        Gap::WorkerStopped { reason } => format!(
            "le processus d'analyse s'est arrêté sur ce fichier ({}).",
            printable(reason)
        ),
        Gap::ChangedDuringScan => "le fichier a changé pendant l'analyse.".into(),
        Gap::ContentNotExtracted => {
            "cette version ne sait pas encore ouvrir ce qu'il contient.".into()
        }
        Gap::PasswordProtected => "il faut un mot de passe pour l'ouvrir.".into(),
        Gap::Damaged { reason } => format!(
            "il est abîmé, donc une partie peut manquer ({}).",
            printable(reason)
        ),
        Gap::TooMuchContent => {
            "il contient trop de choses, ou trop d'archives les unes dans les autres.".into()
        }
        Gap::PartlyScanned => "seule une partie du fichier a été analysée.".into(),
        Gap::Inside { path, gap } => format!("{} : {}", printable(path), self::gap(language, gap)),
        Gap::Others { count } => format!("{count} autres fichiers ou problèmes."),
    }
}

pub(crate) fn signature(language: Language, signature: &Signature) -> String {
    match (language, signature) {
        (Language::English, Signature::Valid { signer }) => {
            format!("Signed by {}", printable(signer))
        }
        (Language::French, Signature::Valid { signer }) => {
            format!("Signé par {}", printable(signer))
        }
        (Language::English, Signature::Altered) => "Broken: modified after signing".into(),
        (Language::French, Signature::Altered) => "Cassée : modifié après la signature".into(),
        (Language::English, Signature::Untrusted { reason }) => {
            format!("Not trusted by this computer ({})", printable(reason))
        }
        (Language::French, Signature::Untrusted { reason }) => {
            format!("Non reconnue par cet ordinateur ({})", printable(reason))
        }
        (Language::English, Signature::Unsigned) => "Not signed".into(),
        (Language::French, Signature::Unsigned) => "Non signé".into(),
    }
}

pub(crate) fn quarantine_error(language: Language, error: &QuarantineError) -> String {
    if language == Language::English {
        return sentence(&error.to_string());
    }
    let text = match error {
        QuarantineError::NoFolder => "Le dossier de vos applications est introuvable.".into(),
        QuarantineError::Open(error) => format!("Le fichier n'a pas pu être ouvert : {error}"),
        QuarantineError::Changed => {
            "Le fichier a changé depuis l'analyse. Analysez-le de nouveau.".into()
        }
        QuarantineError::PartOfTheSystem => {
            "Pas fait : c'est un fichier du système, et sans lui l'ordinateur pourrait ne plus \
             marcher."
                .into()
        }
        QuarantineError::GivenBack => "Pas fait : vous avez déjà restauré ce fichier.".into(),
        QuarantineError::Copy(error) => format!("La copie n'a pas pu être faite : {error}"),
        QuarantineError::StillThere(error) => {
            format!("LE FICHIER EST TOUJOURS LÀ, il n'a pas pu être retiré : {error}")
        }
        QuarantineError::Unknown(_) => "Ce fichier n'est plus en quarantaine.".into(),
        QuarantineError::Damaged(reason) => {
            format!("La copie en quarantaine est abîmée ({reason}).")
        }
        QuarantineError::AlreadyExists(path) => format!(
            "Il y a déjà un fichier à cet endroit, et il serait perdu : {}",
            path.display()
        ),
        QuarantineError::Restore { folder, error } => format!(
            "Le fichier n'a pas pu être écrit dans {} : {error}",
            folder.display()
        ),
        QuarantineError::CopyRemains(error) => {
            format!("Le fichier est restauré, mais il est encore en quarantaine aussi : {error}")
        }
        QuarantineError::Folder(error) => {
            format!("Le dossier de la quarantaine n'est pas utilisable : {error}")
        }
        other => other.to_string(),
    };
    sentence(&text)
}

pub(crate) fn update_problem(language: Language, problem: &UpdateProblem) -> String {
    if language == Language::English {
        return sentence(&problem.to_string());
    }
    let text = match problem {
        UpdateProblem::NoFolder => "Le dossier de vos applications est introuvable.".into(),
        UpdateProblem::Read { path, error } => {
            format!("{} n'a pas pu être lu : {error}", path.display())
        }
        UpdateProblem::NoCurl(error) => {
            format!("Le programme `curl` est nécessaire pour télécharger : {error}")
        }
        UpdateProblem::Download(reason) => {
            format!("Le téléchargement a échoué. Êtes-vous connecté à Internet ? ({reason})")
        }
        UpdateProblem::Refused(_) => {
            "Mise à jour refusée : elle a été modifiée, elle ne vient pas du projet Malyx, ou elle \
             demande une version plus récente."
                .into()
        }
        UpdateProblem::Future(created) => format!(
            "Mise à jour refusée : elle est datée du {}, dans le futur. Vérifiez la date de cet \
             ordinateur.",
            date(*created)
        ),
        UpdateProblem::Older(created) => format!(
            "Mise à jour refusée : elle est datée du {}, avant celle qui est installée.",
            date(*created)
        ),
        UpdateProblem::DoesNotWork(reason) => format!(
            "Mise à jour refusée : elle demande peut-être une version plus récente de Malyx \
             ({reason})."
        ),
        UpdateProblem::Write { path, error } => {
            format!("{} n'a pas pu être écrit : {error}", path.display())
        }
        UpdateProblem::Damaged { reason, .. } => format!(
            "La liste des malwares connus est abîmée. Téléchargez-la de nouveau dans les réglages \
             ({reason})."
        ),
        other => other.to_string(),
    };
    sentence(&text)
}

/// Starts with a capital, and holds no character that can deceive.
fn sentence(text: &str) -> String {
    let text = printable(text);
    let mut letters = text.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use malyx_core::Strength;

    use super::*;

    #[test]
    fn the_language_of_the_computer_is_used_unless_another_is_chosen() {
        for (chosen, computer, expected) in [
            (None, None, Language::English),
            (None, Some("fr_FR.UTF-8"), Language::French),
            (None, Some("fr-CA"), Language::French),
            (None, Some("de_DE"), Language::English),
            (Some("en"), Some("fr_FR"), Language::English),
            (Some("unknown"), Some("fr_FR"), Language::French),
        ] {
            assert_eq!(Language::find(chosen, computer), expected);
        }
    }

    #[test]
    fn texts_are_complete_and_well_written() {
        for (name, english, french) in ALL {
            for text in [english, french] {
                assert!(!text.is_empty() && text.trim() == *text, "{name}");
                assert!(!text.contains("  "), "{name}");
                assert!(!text.contains("..."), "{name}: use …");
            }
            let end = |text: &str| text.ends_with(['.', '…', ':', '?']);
            assert_eq!(end(english), end(french), "{name}");
            for sign in ['?', ':', '!'] {
                let mut parts = french.split(sign);
                parts.next_back();
                assert!(parts.all(|part| part.ends_with(' ')), "{name}");
            }
        }
    }

    #[test]
    fn numbers_and_dates_are_easy_to_read() {
        assert_eq!(number(Language::English, 846_017), "846,017");
        assert_eq!(number(Language::French, 1_846_017), "1\u{A0}846\u{A0}017");
        assert_eq!(number(Language::French, 17), "17");
        assert_eq!(files(Language::English, 1), "1 file");
        assert_eq!(files(Language::French, 0), "0 fichier");
        assert_eq!(size(Language::French, 512), "512 octets");
        assert_eq!(size(Language::French, 26_400_000), "26 Mo");
        let now = 1_798_675_199;
        assert_eq!(when(Language::French, now + 5, now), "à l'instant");
        assert_eq!(when(Language::English, now - 60, now), "1 minute ago");
        assert_eq!(when(Language::French, now - 7_300, now), "il y a 2 heures");
        assert_eq!(when(Language::French, now - 86_400, now), "il y a 1 jour");
        assert_eq!(when(Language::French, now - 700_000, now), "2026-12-22");
    }

    /// Reads the source of the whole project.
    #[test]
    fn everything_that_can_be_found_has_a_french_explanation() {
        fn read(folder: &std::path::Path, found: &mut Vec<String>) {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    read(&path, found);
                } else if path.extension().is_some_and(|end| end == "rs") {
                    let source = fs::read_to_string(&path).unwrap();
                    let pieces = source.split("\"malyx/").skip(1);
                    found.extend(pieces.filter_map(|piece| {
                        let (name, _) = piece.split_once('"')?;
                        Some(format!("malyx/{name}"))
                    }));
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = vec![];
        for name in ["malyx-formats", "malyx-worker", "malyx-known"] {
            read(&crates.join(name).join("src"), &mut found);
        }
        assert!(found.len() > 5, "{found:?}");
        for id in found {
            let evidence = Evidence {
                id,
                strength: Strength::Hint,
                summary: "Known malware: A.".into(),
                inside: None,
            };
            assert!(french_evidence(&evidence).is_some(), "{}", evidence.id);
        }
    }

    #[test]
    fn evidence_is_explained_in_the_right_language() {
        let mut found = Evidence {
            id: "malyx/known-malware".into(),
            strength: Strength::Proof,
            summary: "Known malware: WannaCry.".into(),
            inside: None,
        };
        let mut rules = HashMap::new();
        let french = |found: &Evidence, rules: &_| evidence(Language::French, found, rules);
        assert_eq!(french(&found, &rules), "Malware connu : WannaCry.");
        found.id = "a_rule".into();
        found.inside = Some("a\n.exe".into());
        let english = evidence(Language::English, &found, &rules);
        assert_eq!(english, "Known malware: WannaCry. (inside: a\\u{a}.exe)");
        rules.insert("a_rule".to_owned(), "Un script caché".to_owned());
        let expected = "Un script caché. (à l'intérieur : a\\u{a}.exe)";
        assert_eq!(french(&found, &rules), expected);
        assert_eq!(evidence(Language::English, &found, &rules), english);
    }
}
