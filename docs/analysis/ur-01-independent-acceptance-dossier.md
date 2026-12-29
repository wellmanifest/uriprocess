---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "ur-01-independent-acceptance-dossier",
  "kind": "analysis",
  "version": 1,
  "title": "P0 UR-01 Independent Acceptance Review Dossier (PLF-005 / PR-12.json)",
  "status": "proposed",
  "owner": "wellmanifest/uriprocess",
  "scope": "repository",
  "created": "2026-12-29",
  "updated": "2026-12-29",
  "review_after": "2027-03-29",
  "source_revision": "be5dd8cc7a70d9e0081dd7e9913f53724133f048",
  "affected_repositories": [
    "wellmanifest/uriprocess",
    "semcod/planfile",
    "wellmanifest/validation-attestation",
    "wellmanifest/report",
    "wellmanifest/urg",
    "uritime/urireactor",
    "semcod/apifit"
  ],
  "evidence": [
    "repo://docs/analysis/ur-01-independent-acceptance-dossier.report.json",
    "repo://docs/evidence/PR-12.json",
    "https://github.com/wellmanifest/uriprocess/pull/12",
    "https://github.com/semcod/planfile/pull/687"
  ]
}
---

# P0 `UR-01` — Pakiet dowodów do niezależnego odbioru (`PLF-005` / `PR-12.json`)

<!-- docs:section question -->
## Pytanie
Czy materiał dowodowy dla `UR-01` (`wellmanifest/uriprocess/ur-01#primary:bf37a4b65351e835`, powiązany ticket `PLF-005`) jest kompletny, spójny kryptograficznie i gotowy do **niezależnego odbioru**, bez dublowania scalonego `semcod/planfile#687` i bez jakichkolwiek zapisów w natywnym magazynie `.planfile`?

<!-- docs:section scope -->
## Zakres
- **Jednostka odbioru**: `wellmanifest/uriprocess/ur-01` (`PLF-005`, `PR #12`, `head_sha: b3473a082b2f4d1e8e5d8a4eafa729542b84aeba`, `merge_commit: ff0d40d11c9e3e413cc63034419b3c6f68d3d744`, `review_id: PRR_kwDOUT8tUc8AAAABgw5vkA`, `decision_id: D-010-5124`).
- **Bez zmian runtime**: zero modyfikacji w `operations/*.py`, `docs/evidence/PR-12.json` oraz `.planfile/**`; nie powtarzamy implementacji z `semcod/planfile#687`.
- **Granica uprawnień**: `authority: false`, `auto_import: false`, `execution_allowed: false`, `acceptance_granted: false`, `production_gate: "HOLD"`.

<!-- docs:section method -->
## Metoda
Odczyt wyłącznie w trybie `read-only` (stan na `2026-12-29T20:32:30Z`) na następujących dokładnych rewizjach komponentów:

| Repozytorium | Dokładna rewizja (`HEAD`) |
| --- | --- |
| `wellmanifest/uriprocess` | `be5dd8cc7a70d9e0081dd7e9913f53724133f048` |
| `semcod/planfile` | `000cf3b8cffc2d172afb960b4934eea86535b7f3` (`#687`) |
| `wellmanifest/validation-attestation` | `f78043835e63bfb6c3633699285bb7d20672ed12` |
| `wellmanifest/report` | `05d0dd75b1890e571971b5e6c812b66644a072c1` |
| `wellmanifest/urg` | `83f8e122940daecda86be53258192c949a4bb01e` |
| `uritime/urireactor` | `bc3d89ebd52fdc0a616c65d9e9fa51c8bcfe4396` |
| `semcod/apifit` | `884a3ca4a790cc66777ad17be1cfaff5f18167df` |

<!-- docs:section evidence -->
## Dowody
- Maszynowy raport JSON: `docs/analysis/ur-01-independent-acceptance-dossier.report.json` (`wellmanifest.uriprocess/ur-01-independent-acceptance-dossier/v1alpha1`)
- Plik dowodowy kryterium: `docs/evidence/PR-12.json` (`PR #12`, `head_sha: b3473a082b2f4d1e8e5d8a4eafa729542b84aeba`, `merge_commit: ff0d40d11c9e3e413cc63034419b3c6f68d3d744`, `review_id: PRR_kwDOUT8tUc8AAAABgw5vkA`, `decision_id: D-010-5124`)
- Referencja scalonej poprawki readbacku: `semcod/planfile#687` (`000cf3b8cffc2d172afb960b4934eea86535b7f3`)

<!-- docs:section facts -->
## Fakty

### 1. Trzy typy skrótów SHA-256 (`UR-01` / `PR-12.json`)
| Typ skrótu | Obiekt | Wartość SHA-256 | Zgodność |
| --- | --- | --- | --- |
| 1. `criterion_sha256` | `wellmanifest/uriprocess/ur-01#primary:bf37a4b65351e835` (`v1`) | `bf37a4b65351e835031f294f51e210f3105dcb0980df87432e617b154cf66dca` | zadeklarowany |
| 2a. Plik dowodowy | `docs/evidence/PR-12.json` | `b4d96b2692902c5fb80c632c7b081ef804be762f773fdf84b5251ebb2753b5ca` | obliczony na żywo |
| 2b. Fixture przy merge'u | `tests/fixtures/pinned-adapter/provenance.json` (`@ff0d40d1`) | `03d6812ddd06e14174cdf1ca85bafbca212fe69d7e8581d166d2242d0cbcf99b` | `match: true` |
| 2c. Fixture przy merge'u | `tests/fixtures/pinned-adapter/uriprocess.json` (`@ff0d40d1`) | `7b3b38cd032ab753c1d106e59e2c53b45336d78f06fe7899fe64808c28126390` | `match: true` |
| 3. Kanoniczny dowód | Kanoniczny JSON (`sort_keys=True`, kompaktowy) `PR-12.json` | `3dd6929a30f088641934bc7fbf3f0110395d45b992e258c287865d52c8fdedcc` | obliczony na żywo |

### 2. Wyniki na żywo (read-only)
| Komponent | Wynik | Kluczowe pola / diagnozy |
| --- | --- | --- |
| `URG` (`audit_criterion_evidence_files`) | `PASS` | `report_digest: sha256:eeca5b0b37180405368345be383af7966c8d119261fe67c122c96e1b7849d4c4` |
| `Validation Attestation #31` | `PASS` | `errors: []`, `passed: true` |
| `Planfile #687` (`evaluate_attestation_acceptance_mapping` na `PLF-005`) | `HOLD` | `mapping_valid: false`, `mapping_digest: sha256:4d1af7de34860b980d0c10a04d47df10f41c2399320e500d9ae6fa62f7abca88`, `findings: ["invalid_validation_attestation", "stale_or_invalid_validity_window", "invalid_anti_replay", "code_review_not_criterion_acceptance"]`, `writes_live_store: false`, `ticket_evidence_journal_exists: false`, `persisted_criterion_acceptances: 0` |
| `URIReactor` (`qualify_nxdo_advisory_proposal`) | `QUALIFIED` | `counts: {"proposed": 0, "skipped_protected": 1, "rejected": 0}` — chroni istniejący `DONE` ticket `PLF-005`, zero duplikatów |
| `Report #45` (`render_acceptance_validation_markdown`, self-check) | `PASS` | `finding_count: 0`, `ur_01_signed_acceptance_manifest_present: false` |
| `ApiFit` (`compare_contracts`, sonda kompatybilności przed merge) | `mapped` / `no_fit` | `match -> mapped`, `enum_drift -> no_fit`, `unknown_type -> no_fit`, `auto_apply_allowed: false` |

### 3. Migawka KPI
| KPI | Wartość |
| --- | --- |
| Formalne odbiory (`formal_acceptances`) | `0` |
| Czas od scalenia do odbioru (`native_merge_to_accepted_seconds`) | `null` (`n = 0`) |
| Powtórne rekomendacje (`duplicate_recommendations`) | `0` |
| Niezgodności wykryte przed merge (`pre_merge_mismatches_caught_in_probe`) | `2` (`enum_drift`, `unknown_type`) |
| Odsetek `UNKNOWN/HOLD` przy braku uprawnień | `1.0` (`100%`) |

<!-- docs:section hypotheses -->
## Hipotezy
1. Strona dowodowa i readback (`URG`, `VA #31`, `Planfile #687`, `URIReactor`) są technicznie gotowe do odbioru — jedyną blokadą jest brak rzeczywistej decyzji niezależnego recenzenta i autoryzacji właściciela.
2. Kontrakt `URIReactor` poprawnie chroni `DONE` (`PLF-005`), eliminując ryzyko wtórnej rekomendacji dla `UR-01`.

<!-- docs:section limitations -->
## Ograniczenia i braki uprawnień
Do przejścia z `EVIDENCE_BOUND / HOLD` do formalnego `ACCEPTED` brakują dokładnie 4 elementy:
1. `independent_reviewer_criterion_acceptance_decision` (decyzja niezależnego recenzenta dla `UR-01`, odrębna od code review `PR #12`).
2. `criterion_acceptance_attestation_with_valid_validity_window_and_nonce` (atestacja typu `criterion_acceptance` z ważnym oknem czasowym i `nonce` anti-replay).
3. `explicit_owner_authorization_for_native_store_persistence` (jawna zgoda właściciela na zapis w `.planfile`).
4. `authorized_planfile_append_ticket_evidence_write_and_second_native_readback` (autoryzowany zapis przez `Planfile.append_ticket_evidence()` i drugi natywny odczyt przez `read_criterion_acceptances_from_journal()` potwierdzający dokładny `criterion_id`, `criterion_version`, `criterion_sha256` oraz rzeczywisty czas `merge_to_accepted_seconds`).

Plik `.planfile/events/ticket-evidence.jsonl` nie istnieje w `wellmanifest/uriprocess` (`persisted_criterion_acceptances: 0`).

<!-- docs:section recommendations -->
## Rekomendacje
1. Nie powtarzać scalonego `semcod/planfile#687` i nie tworzyć syntetycznych decyzji ani bezpośrednich zapisów do `.planfile`.
2. Przekazać powyższy pakiet (`ur-01-independent-acceptance-dossier.report.json`) niezależnemu recenzentowi; dopiero po uzyskaniu decyzji i jawnej `owner_authorization` wykonać autoryzowany zapis oraz drugi natywny odczyt.
