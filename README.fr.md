<p align="center"><img src="assets/logo.png" width="140" alt="Logo de Malyx"></p>

<h1 align="center">Malyx</h1>

<p align="center"><b>Un analyseur de fichiers léger et open source, qui explique ses verdicts.</b><br>
<a href="README.md">English</a></p>

> [!WARNING]
> **N'utilisez pas la version 3.0.0 ni les précédentes.** La 3.0.0 publiée ne contient
> aucune règle de détection, déclare sains des fichiers qu'elle n'a pas pu lire, et peut
> annoncer une mise en quarantaine alors que le fichier est toujours là. Le projet est
> réécrit en Rust et les versions Python ne seront pas corrigées
> ([liste complète, en anglais](docs/regressions.md)).

> [!IMPORTANT]
> **Ceci est un premier aperçu. Il ne protège pas votre ordinateur.** Ses 28 règles
> reconnaissent trois familles de malwares et quelques comportements suspects. Sa première
> liste contient 846 017 fichiers malveillants, tous d'avant 2025. C'est loin de ce que
> connaît un antivirus : gardez Microsoft Defender ou le vôtre.

## Ce qui le distingue

La plupart des analyseurs répondent « sain » ou donnent un score. Malyx dit ce qu'il a
trouvé **et ce qu'il n'a pas pu regarder** :

| Verdict | Dans le terminal | Sens |
|---|---|---|
| Malveillant | `MALICIOUS` | Au moins une preuve |
| À vérifier | `NEEDS REVIEW` | Des indices, mais aucune preuve |
| Incomplet | `INCOMPLETE` | Une partie n'a pas été lue, et la raison est donnée |
| Aucune menace trouvée | `NO THREAT FOUND` | Tout a été analysé |

- **Pas de preuve, pas d'accusation.** « Malveillant » exige une preuve testée. Des
  indices, même nombreux, vous demandent seulement de regarder. Aucune fausse alerte sur
  391 308 fichiers de Windows, de Linux et d'outils courants, ni sur le million de
  fichiers qu'ils contiennent.
- **Jamais « sain ».** Si quelque chose a été sauté, la réponse est « incomplet ».
- **Regarde dans les archives.** ZIP, 7z, TAR, gzip, bzip2, XZ, Zstandard et les formats
  qui en dérivent, même les unes dans les autres, et sans rien écrire sur le disque.
  L'`app.asar` des applications Electron, comme Discord, est ouvert aussi.
- **Regarde dans les documents.** Les macros et les fichiers joints de Word, Excel et
  PowerPoint, les scripts des PDF, les objets cachés dans les RTF, et les fichiers ajoutés
  aux pages OneNote.
- **Relit les scripts brouillés.** En PowerShell, JavaScript et VBScript, les textes
  coupés, inversés ou codés sont remis au clair, sans rien exécuter. Malyx dit quels mots
  dangereux étaient cachés.
- **Isolé.** Un fichier piégé pourrait attaquer l'analyseur lui-même. Les fichiers sont
  donc ouverts par un processus à part, qui ne peut ni lire vos autres fichiers, ni
  utiliser le réseau, ni lancer de programme. `malyx self-test` le vérifie sur votre ordinateur.
- **Léger.** Moins de 200 Mo de mémoire avec 5 000 règles, même pour un fichier de 2 Go
  ou une grosse archive ([mesures et méthode](docs/benchmarks.md)).
- **Privé.** Tout se passe sur votre ordinateur, et rien sur vous ou vos fichiers n'est
  jamais envoyé. Seule la commande `malyx update` utilise le réseau, pour télécharger un
  fichier.
- **Mises à jour signées.** Les nouvelles règles et les malwares connus ne peuvent venir que
  du projet. Une mise à jour modifiée ou plus ancienne est refusée
  ([comment](docs/updates.md)).

## L'application

<p align="center"><img src="docs/window.fr.png" width="780" alt="La fenêtre de Malyx, après une analyse"></p>

Déposez des fichiers dans la fenêtre pour les analyser. Activez la protection, et ce qui arrive
dans vos téléchargements est analysé en arrière-plan, même quand la fenêtre est fermée. Les
fichiers malveillants vont tout seuls en quarantaine, et la fenêtre s'ouvre pour vous
prévenir.

**Dans les dossiers surveillés, aucun nouveau programme ne démarre avant la fin de son
analyse.** Sous Windows, il faut parfois l'ouvrir de nouveau quelques secondes plus tard. Sous
Linux, il démarre simplement un instant après, avec le paquet pour Fedora ou Debian. Cela
n'utilise aucun pilote et [a des limites](docs/architecture.md#preventing-the-start-of-a-file)
(en anglais).

## Installer

Prenez la dernière version sur la
[page des versions](https://github.com/maelmeriguet4-glitch/MalyxScanner/releases) :

| Système | Fichier |
|---|---|
| Windows 10 et 11 | `malyx-…-windows-setup.exe` |
| Fedora, openSUSE | `malyx-…-linux-x86_64.rpm` |
| Debian 12, Ubuntu 22.04, Mint 21 et plus récents | `malyx-…-linux-x86_64.deb` |
| Autre Linux | `malyx-…-linux-x86_64.tar.gz`, à extraire où vous voulez. Sans le blocage |

Ouvrez ensuite **Malyx** depuis le menu de votre ordinateur. Les paquets apportent aussi la
commande `malyx`. Sous Windows, elle est dans `%LOCALAPPDATA%\Programs\Malyx`.

Windows prévient que l'éditeur est inconnu : signer un programme coûte de l'argent, et le
projet n'en a pas. « Informations complémentaires », puis « Exécuter quand même » l'ouvre. Le
fichier `SHA256SUMS` permet de vérifier un téléchargement.

## Le compiler vous-même

Avec [Rust](https://rustup.rs) installé :

```bash
git clone https://github.com/maelmeriguet4-glitch/MalyxScanner
```

```bash
cd MalyxScanner
```

Télécharger les malwares connus :

```bash
cargo run --release --bin malyx -- update
```

Ouvrir l'application :

```bash
cargo run --release --bin malyx-app
```

Sous Linux, elle a besoin du paquet `libxkbcommon-x11`, appelé `libxkbcommon-x11-0` sur Debian
et Ubuntu.

Ou analyser un fichier ou un dossier dans le terminal :

```bash
cargo run --release --bin malyx -- scan CHEMIN
```

Sous Windows, la réponse dit aussi qui a signé un programme, et s'il a été modifié
depuis.

| Option | Effet |
|---|---|
| `--rules DOSSIER` | Utiliser vos règles YARA. Elles donnent des indices, jamais des preuves |
| `--known FICHIER` | Signaler les fichiers dont l'empreinte SHA-256 est dans ce texte, une par ligne. Un nom peut suivre chacune |
| `--json` | Un objet JSON par ligne |
| `--sarif` | Un document SARIF, pour GitHub et les éditeurs de code |
| `--quarantine` | Mettre les fichiers malveillants en quarantaine |
| `--all` | Lister aussi les fichiers de dossiers où rien n'a été trouvé |
| `--timeout SECONDES` | Temps accordé aux règles pour chaque fichier (120 par défaut) |

| Code de sortie | Sens |
|---:|---|
| 0 | Aucune menace trouvée |
| 1 | Malveillant |
| 2 | Commande incorrecte, règles, liste ou mise à jour impossibles à charger, isolation qui ne marche pas, ou action qui a échoué |
| 3 | À vérifier |
| 4 | Analyse incomplète |

### Surveiller vos téléchargements

Analyser chaque fichier qui arrive, jusqu'à ce que vous l'arrêtiez avec Ctrl+C :

```bash
cargo run --release --bin malyx -- watch --quarantine
```

Donnez des dossiers pour surveiller autre chose que vos téléchargements. `malyx history`
liste ce qui a été trouvé. Il utilise 60 Mo de mémoire, et aucun temps de processeur tant
que rien n'arrive. Rien n'est encore bloqué : un fichier peut être ouvert avant la fin de son
analyse.

### Quarantaine

La quarantaine garde un fichier dangereux là où il ne peut rien faire, et peut le rendre.
Ajoutez `--quarantine` à une analyse pour y mettre ce qui est malveillant. Ce qui est
seulement à vérifier n'est jamais déplacé sans vous, ni les fichiers du système.

| Après `malyx quarantine` | Effet |
|---|---|
| `add FICHIER` | Mettre vous-même un fichier en quarantaine |
| `list` | Voir ce qui est en quarantaine |
| `restore ID` | Rendre un fichier. Il n'en remplace jamais un autre : `--to DOSSIER` choisit un autre endroit |
| `delete ID` | Détruire un fichier pour toujours |

## Feuille de route

| Palier | Contenu | État |
|---|---|---|
| 0 | Nouvelle base, verdicts honnêtes, mémoire mesurée | Fait |
| 1 | 4.0 alpha : premières règles, analyse isolée, signatures Windows | Fait |
| 2 | 4.0 bêta : archives, Office, PDF, scripts, mises à jour signées, première liste de malwares | Fait |
| 3 | 4.0 : application, dossiers surveillés, quarantaine | Fait |
| 4 | 5.0 : blocage avant exécution, sans pilote noyau | Fait |
| 5 | 6.0 : antivirus complet, si le projet réunit assez de mainteneurs | |

Jusqu'au palier 5, Malyx complète votre antivirus, il ne le remplace pas.

## Participer

- [Contribuer](CONTRIBUTING.md) : une règle, c'est un fichier et deux tests
- [Architecture](docs/architecture.md)
- [Mises à jour](docs/updates.md)
- [Publier une version](docs/releases.md)
- [Signaler une faille](SECURITY.md)

Ces documents sont en anglais, mais les tickets en français sont les bienvenus.

Sous licence [Apache 2.0](LICENSE). Les versions jusqu'à la 3.0.0 restent sous licence MIT.
