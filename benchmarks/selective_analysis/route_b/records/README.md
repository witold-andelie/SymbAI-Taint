# Result records of the Route B studies

These are byte copies of the files that the formal runs wrote. Studies 4 to 10 have the full record of
every trial (`records.json`), the plan of the run and its summary. Studies 1 to 3 have only the summary
of results and, where one was written, the decision. Test binaries, extracted third-party code, model
weights and predictions are not included.

| Folder | Study | Original run directory | Results |
| --- | --- | --- | --- |
| `study1-pilot` | First Route B pilot | `route-b-information-20261118T163008557109Z` | [WSL results](../README.md#wsl-results) |
| `study2-types-v2` | Type pilot v2 | `route-b-type-training-v2-20261120T200823775624Z` | [Type pilot v2 results](../README.md#type-pilot-v2-results) |
| `study3-types-v3` | Type pilot v3 | `route-b-type-training-v3-20261121T001331640123Z` | [Type pilot v3 results](../README.md#type-pilot-v3-results) |
| `study4-v4` | Route B v4 | `route-b-v4-run-20261121T074927114386Z` | [v4 results](../README.md#route-b-v4-structural-selection-results) |
| `study5-v5` | Route B v5 | `route-b-v5-run-20261122T222921001778Z` | [v5 results](../README.md#route-b-v5-cascade-headroom-results) |
| `study6-external-tools` | External baseline | `external-run-20261227T202539Z` | [External baseline](../README.md#external-baseline-on-the-v5-panel) |
| `study7-early-stop` | Early stop | `early-stop-run-20261227T221442Z` | [Early stop](../README.md#early-stop-of-the-concrete-checker-on-the-v5-panel) |
| `study8-optimization-levels` | Optimization levels | `compile-level-run-20261227T225639Z` | [Optimization levels](../README.md#optimization-levels) |
| `study9-table-reads` | Exact table reads | `table-read-run-20261228T001821Z` | [Exact table reads](../README.md#exact-table-reads-in-the-symbolic-checker) |
| `study10-emulation` | Emulated concrete checker | `emulation-run-20261228T234547Z` | [Emulated concrete checker](../README.md#emulated-concrete-checker) |
| `study10-development` | Check on the 141 development queries before Study 10 | `emulation-check-20261228T230909Z` | [Emulated concrete checker](../README.md#emulated-concrete-checker) |
| `study11-development` | Functions of Studies 4 and 5 at four input widths; development data for a planned study, no evidence | `width-development-20261229T164329Z`, `width-development-20261229T172521Z` | [Protocol draft](../width_protocol.md) |

In `records.json`, one entry is one request: `case` (query), `group` (program group), `arm` (method),
`repetition`, `status` (`excluded_within_scope` means safe), `charged_seconds`, and `correct`, which was
added after all trials had been collected. `charged_for_m2` is the time used in the comparisons, where an
undecided request costs the full budget. Some plans name paths of the machine on which the run was made.
In `study10-development`, `runs.json` and `summary.json` are copies of the check, and `queries.json` lists the input
range and the capacity of each development query; `scripts/report_development_headroom.py` reads all of them.

## SHA-256

```text
2e616ad9d75f55366cec00ec822a8b579a6773bbad4f11d5c11febeb624a4123  study1-pilot/summary.json
91a967471579d90aa54ff968509c12a3cbc74e296ccf6a70a648c1cdb7371a50  study2-types-v2/decision.json
88504cae09ec71d3855e7215b02d00b7655cc0783d77f8885124d7af27890bc3  study2-types-v2/summary.json
7d135541a008912242dd7e6c0bb588d1889ea715c33c23c95d94d7a9ed56354f  study3-types-v3/decision.json
aeb58cb89bf5b52f6d9eb938f7510c7c6e615fe83e176d5ee89123ee95f09c82  study3-types-v3/summary.json
a410a8ac59bcaa4dfd66a169546c0ccd70d5312e950848555b20ddc8410bc168  study4-v4/plan.json
926fe40a81259d76fa0d63c46cdea1e98f253f1767627b5b632569be64596a42  study4-v4/records.json
f0b737f760bca2c98c7346a886704bb877bfac412942a7551f881f1b34cc7bd1  study4-v4/summary.json
8b1b264d431ff08a4dcb872f4de6092c8084bbf059b357f4f3468b8520554783  study5-v5/plan.json
981ed5251fedcb895ba2f94ee78530834f6b17e8532009d66b0f283fea6302cf  study5-v5/records.json
edb3e0b15a25927486c39f4b0f58eb6463bb17e6181ffda171787cb5243c2fc5  study5-v5/summary.json
86b2c7873cc7121fa122da0a5d62f0ec21ef77c309ada8ddf64bd34d1cae9923  study6-external-tools/plan.json
821f10f0b8c73968f1672a6e91083bb72622b773a2e2cd4cac97ecea42e352c4  study6-external-tools/records.json
3ef7c6d5ac6e1eaab87f52745238538c785f93b022bb63a7fbcf3f0f0c9c1906  study6-external-tools/summary.json
b3555188fce31f76d923804ae3d9ec77f2066e0fee120fdec022abdfd462ca87  study7-early-stop/plan.json
206b4202c2d7c4dea7802ab46d25fe4a5bf588e713c1023e7e11c5a4520f597d  study7-early-stop/records.json
92b634578a37809afdf3bcf29dcb3bbb31a9ab7eb13f5c624e1ef9e4b87db2b9  study7-early-stop/summary.json
b6245fb07621aae58d9d130fab63a9a2db8e9f5e5c9bd8b054c29f1aed480228  study8-optimization-levels/plan.json
201dae0e53568a4b95078327dd7ea66109f7d17143a13896cbe981c0e431e4cb  study8-optimization-levels/records.json
ebed99b25a5856603bfb5b3964446107aa3ecb81247c6dee47584f48b388bac4  study8-optimization-levels/summary.json
0daeecc9a84e48115916248ae4d261312c3fead6b5c43e950615383ddb7a3427  study9-table-reads/plan.json
2760cdc5a56f3aecf07c0a7a0f4808b2bfd5923b1b76844e36edee2c6e5f673f  study9-table-reads/records.json
9f1a85c369833ff63ab312d920b778235fae96d030d721ea74733e0f633f02b8  study9-table-reads/summary.json
d06dc9599549a823b4862646a1d4c273de747ee363d3c6da71eac1ab23b85014  study10-emulation/plan.json
e0d01249c52ceab3eff7b742c941b73fbe37682a47b6b1a5a76271e9c6043cf6  study10-emulation/records.json
ad2b26df9e4fa9715bd943354b4ece16ba30c8818161e9daedd6d1cf80268282  study10-emulation/summary.json
fa79e438786bd8dcdc385250e9975508e13af1c71b61e4e7ae018ba27df50def  study10-development/queries.json
1f7168dcab3aaa90999888da6b91b2dae6e1f48410fba59775dd1c9636b62737  study10-development/runs.json
20659fa12e279884234b1424cbd701e2198ccde078133754e689215b4a3cf59e  study10-development/summary.json
3ac39efda1015eda81e7943f2ed2154214b5fae90ed639067775c531db3ab376  study11-development/panels.json
f61730767bce7b745b32dc51df287af9ce154daa3f6402c983fc661ea1ad93ce  study11-development/summary.json
2b9ff3be5ff714953b4f48b69c17415fd08ca578120b4cabd4b5c7ec2946339c  study11-development/trials.csv
```
