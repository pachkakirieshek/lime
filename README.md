## Lime


**Lime** is a Python CLI wrapper for Arch Linux AUR helpers (`paru`, `yay`). It applies static heuristics to `PKGBUILD` files and reports risk signals before installation. It can ask for confirmation on higher-risk results. Static analysis cannot guarantee that a package is safe.

> 🛡️ **Read before you build.** Lime highlights selected suspicious patterns so you can decide what needs a closer look.

---

##  Key Features & Advantages

*  **Verified build copy:** The `makepkg` path builds a local copy of the analyzed `PKGBUILD`. If that path fails, installation stops by default. The opt-in `--allow-fallback` lets `paru`/`yay` fetch the package independently and does not preserve this guarantee.

*  **Unicode normalization:** The analyzer maps a selected set of visually similar characters and removes several zero-width characters. This can help selected pattern checks, but is not a complete Unicode defense.

* **Dependency scanning:** Lime uses lightweight pattern matching to inspect declared `depends`, `makedepends`, `checkdepends`, and `optdepends` entries for selected network tools. This is not a complete shell or dependency analysis.

*  **Rule checks:** `plugins.py` contains class-based checks for SSH access, cron, systemd, network listeners, environment changes, shell obfuscation, and sensitive-resource indicators. Other heuristics are in `analyzer.py`.

*  **Change warnings:** Lime compares a fetched `PKGBUILD` with the cached copy and reports selected suspicious additions. This is a heuristic warning, not a complete tampering detector.

*  **Runtime dependencies:** Lime requires Python 3.9 or newer and the `requests` package. It is installed as a Python CLI, not as a standalone binary.

*  **Language selection:** Some interface strings support English and Russian through the `LIME_LANG` environment variable. Not all output is localized yet.

---

## 📦 Installation

The package is available in the **AUR**. Install it using your preferred AUR helper:

```bash
yay -S lime-bin
# or
paru -S lime-bin
```

## Usage

Install a package:

```bash
lime package-name
lime -S package-name
```

Audit without installing, list cached reports, check for changed PKGBUILDs, or purge old cache files:

```bash
lime audit package-name
lime list
lime update
lime purge
```

`--json` emits one JSON document for `audit`, `list`, `update`, and `purge`. It is not supported for installation commands.

`--allow-fallback` is opt-in: after a `makepkg` failure, it permits `paru`/`yay` to fetch independently; without it, installation stops.

Use `lime audit package-name --verbose` for explanations. Installation skips analysis
for built-in whitelisted package names; `audit` still runs the checks.

## Risk levels

| Level | Meaning | Install behavior |
| --- | --- | --- |
| Low (0–50) | Few significant heuristic signals | Continues automatically; review any listed notes |
| Euclid (51–120) | Signals that merit a manual look | Continues with warnings |
| Keter (121–220) | Serious combination of signals | Requires confirmation |
| Die (221+) | Critical signal(s), such as a filesystem-destruction command | Requires confirmation |

Lime looks for explicit PKGBUILD indicators of camera, microphone, location,
screen capture, input-device, clipboard, and Secret Service access. It also
reports broad Flatpak device and filesystem permissions. These are low-weight
heuristic hints. A match does not prove that an installed app requests runtime
permission or spies on you. References only in full-line comments are ignored.
Ordinary `curl`/`wget` references and unfamiliar download hosts carry less weight
than execution of downloaded code. These scores are heuristics, not probabilities.

The AUR package `max-bin` is the binary MAX messenger. Lime gives that package
a `Die` result as a name-based Easter egg (`OH MY GOD ITS MAX`). This is not a
claim that Lime proved the package malicious. Lime still reports other findings
from its `PKGBUILD`.

## Project structure

| Module | Role |
| --- | --- |
| `core.py` | Install, audit, list, and update commands |
| `analyzer.py` | Static heuristics and risk scoring |
| `plugins.py` | Additional PKGBUILD checks |
| `graph.py` | Declared dependency scanning |
| `diff.py` | Heuristic warnings for selected PKGBUILD changes |
| `sandbox.py` | Subprocess timeouts; commands run without Bubblewrap process isolation |
| `output.py` | Terminal reports and cached-package listing |

## 🌐 Localization

Some CLI strings support English and Russian. Set `LIME_LANG` to select a language:

```bash
export LIME_LANG=en
export LIME_LANG=ru  # Enforce Russian interface
```

## 🤝 Contributing

To add a heuristic, inherit from `Rule` in `lime/plugins.py`:

```python
from lime.plugins import Finding, Rule


class MyCustomSecurityRule(Rule):
    def check(self, text: str) -> list[Finding]:
        return []
```

## ⚠️ Disclaimer 
Lime does not guarantee that a package is safe. Its static checks can miss
obfuscated or dynamically generated behavior and can report benign patterns.
Review the `PKGBUILD` and source before installation.

Run the tests with:

```bash
python -m unittest discover -s tests -v
```





























































































































































































































































































































































.








































































































.



















































































































































































































.












































.
































For Redditors (The PG-13 / Moderator-Friendly Edition)

Congratulations, you found the hidden boss room. Since some of you spent your weekend doing a forensic linguistics breakdown of my em-dashes and emojis, here is the official changelog for the drama:
 • Yes, I used an LLM to format the initial README. Not because I can't write, but because spending 3 hours manually aligning Markdown tables and ASCII trees is a terrible use of time. I used an AI assistant as an advanced IDE to skip the boring routine.
 
 • Yes, I read the actual technical feedback. Beneath the 99% noise about punctuation and emojis (and people completely missing the Disclaimer right above this section), a few sharp folks pointed out genuine architectural flaws.
 
 • So I fixed them. Lime has officially moved past the hobby-MVP stage:
  • Subprocess wrapper: helper commands use timeouts. Bubblewrap isolation is not implemented; requesting it fails closed instead of silently running without isolation.
	 • No More Regex Illusions: The pattern matching is clearly documented for what it is, and I added ShellObfuscationRule specifically to catch that $foo$bar$baz$qux dynamic variable trick you guys flexed in the comments.
  • Verified build copy: the makepkg path builds the locally saved, analyzed PKGBUILD. Fallback is disabled by default; --allow-fallback permits independent paru/yay fetching and loses that guarantee.
(Meanwhile, somewhere out there, a student who legitimately uses em-dashes just failed an automated AI detector, and a grandma got banned for using too many emojis).

Look, I get the skepticism around "AI slop." Nobody wants unverified, copy-pasted garbage—especially in security tools. But let’s be real for a second and look at the peak irony here:

 • Clicking "Next -> Next -> I Agree" on a 100-page corporate Terms of Service and data-mining privacy policy without reading a single word? "Well, that's different, everyone does it!"
 • Blindly hitting Enter when your AUR helper asks if you want to inspect a sketchy PKGBUILD, completely trusting a random maintainer named xX_LinuxLover_Xx? "Well, the community probably checked it (maybe)..."
 • A developer uses an AI assistant to help write and format code? "BURNT AT THE STAKE! AUTOMATION IS HERESY!"
 
 If we are going to be purists terrified of automation, why stop at AI? Uninstall modern IDEs. Disable syntax highlighting, code completion, and linters. Go back to writing code in raw ed    or on paper punch cards. Why use a search engine to find an answer in 3 seconds when you could walk to a library and read an encyclopedia?
 
        You spent hours micro-analyzing my em-dashes and emojis like you're writing a PhD thesis on "AI-induced punctuation decay," while 99% of the thread didn't even scroll down to the g     iant Disclaimer. It literally says Lime is a lightweight heuristic filter, not an enterprise silver bullet.
Thanks for the free security audit (and the temporary shadowban). Your paranoia actually made this tool ten times better. Stay safe, read your PKGBUILDs, and yes—Hatsune Miku is staying in the git history.

(Lol, I wrote this section using AI too).
