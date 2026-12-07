# Nyx corpus (first party)

* Upstream: `tests/benchmark` in getnyx/nyx at a pinned commit. Licence
  GPL-3.0-or-later.
* Cases: 1141 enabled cases outside the CVE set (593 vulnerable), across the
  languages Nyx supports, from `ground_truth.json`.
* **First party.** The corpus is written by the Nyx project and used to develop
  Nyx, so results on it are mainly a regression signal. The pinned commit is newer
  than the stable Nyx release.
* Scoring: file-level, because safe cases carry no vulnerability class.
