# Errors of the Python version

Each error found in MalyxScanner 3.0.0 is listed here, with the test that
prevents its return. A milestone is finished only when its lines have a test.

File names refer to the
[last Python commit](https://github.com/maelmeriguet4-glitch/MalyxScanner/tree/fcbdf327279fce0442ff40411116bddd232f6d16).

## Prevented by a test today

| No. | Error | Where it was | Test |
|---:|---|---|---|
| 1 | The release contains no detection rule | `MalyxScanner.spec:9` | `regression_01_every_rule_file_is_shipped` |
| 2 | An unreadable file is declared clean | `analyzer.py:183` | `regression_02_*` |
| 3 | A program renamed `.jpg` or `.pdf` is not noticed | `filetype.py:164` | `regression_03_*` |
| 4 | Quarantine reports success while the file is still there | `remediation.py:86` | `regression_04_*` |
| 6 | Deleting a link destroys the file it points to | `remediation.py:276` | `regression_06_a_link_is_refused` |
| 7 | Restoring overwrites an existing file | `remediation.py:180` | `regression_07_restoring_never_replaces_a_file` |
| 8 | A name that contains `_part` is never watched | `sentinel.py:54` | `regression_08_no_name_is_left_out` |
| 9 | Going back to the Downloads folder is ignored | `sentinel.py:152` | `regression_09_going_back_to_a_folder_works` |
| 10 | Switching the watcher off and on can leave it off, without saying so | `sentinel.py:112` | `regression_10_the_last_choice_wins` |
| 11 | A padded program is "not a program" | `analyzer.py:149` | `regression_11_padding_does_not_hide_a_program` |
| 12 | UTF-16 text is ignored in big files | `strings_extractor.py:71` | `regression_12_the_end_of_a_big_file_is_scanned_too` |
| 13 | The Windows signature is never verified | `pe_analysis.py:133` | `regression_13_*` |
| 14 | The word "decrypt" means "ransomware" | `strings_extractor.py:35` | `harmless_files_are_not_accused` |
| 15 | Legitimate software is called a trojan | `pe_analysis.py:16` | `harmless_files_are_not_accused`, and `check-corpus` on real software |
| 16 | The EICAR test file is only "suspicious" | `risk_score.py:2` | `regression_16_eicar_is_a_proof` |
| 17 | No YARA engine on recent Python versions | `requirements.txt:7` | `regression_01_every_rule_file_is_shipped`: the engine is part of the program |
| 20 | Detections are lost when notifications are off | `app.py:483` | `regression_20_detections_are_written_even_if_nobody_listens` |
| 21 | The window no longer closes after an alert | `app.py:527` | `the_window_scans_what_is_dropped_and_closes_after_an_alert`, in the real window |
| 22 | Drag and drop does nothing (found by reading, not run) | `app.py:274` | The same one, and `regression_22_dropped_files_are_scanned` |
| 26 | A rule that fails or takes too long counts as "nothing found" | `yara_scanner.py:94` | `an_invalid_rule_is_an_error_and_not_a_silent_skip`, `a_rule_that_never_ends_is_a_gap` |
| 27 | Changing the watched folder during a scan makes every file "new" | `sentinel.py:391` | `regression_27_*` |
| 28 | A watched folder that does not exist gives no error | `sentinel.py:310` | `regression_28_a_missing_folder_is_told` |
| 29 | An access error on a file named `antivirus…` raises an alert | `sentinel.py:290` | `regression_29_a_name_is_not_an_alert` |
| 30 | Quarantine freezes the window, 13 s for 100 MB | `remediation.py:51` | `regression_30_the_window_answers_during_a_quarantine` |
| 31 | Restoring loses the Windows "comes from the Internet" mark | `remediation.py:180` | `regression_31_a_file_still_comes_from_internet` |

## Gone with the code

| No. | Error | Where it was |
|---:|---|---|
| 5 | The sandbox receives the whole parent folder, with network access | `sandbox.py:77` |
| 18 | The AI module sends more than announced, to unexpected models | `ai_analyst.py:275` |
| 19 | The API key is stored in clear text or corrupted | `app_config.py:87` |
| 23 | Ollama does not work without a fake key | `result_view.py:539` |
| 24 | The Gemini key appears in error messages | `ai_analyst.py:320` |
| 25 | The VirusTotal button fails | `result_view.py:1193` |
| 32 | Two tests check nothing | `tests/test_analyzer.py:201`, `:215` |

If one of these features returns, its line moves back up and gets a test.
