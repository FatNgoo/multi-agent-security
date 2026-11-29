# Synthetic Windows security logs
All records are simulated, not actual Sysmon/Zeek exports. UTC, 2026-11-20, four hosts. Zeek JSON lines .log and ASCII .tsv are equivalent alternatives; Sysmon XML and JSONL are equivalent alternatives. Do not ingest both representations together. Fields are representative subsets, not complete vendor schemas. No real malware or network traffic. All public-facing addresses are documentation ranges.

## Scenarios
P01 Run key (T1547.001); P02 Startup folder (T1547.001); P03 service registry indicator (T1543.003); P04 task file indicator (T1053.005); P05 WMI subscription artifacts (T1546.003, incomplete evidence of execution). C01 regular TLS beacon-like traffic; C02 variable-interval HTTP beacon-like traffic; C03 repeated high-entropy DNS labels (suspected DNS C2, not proof of tunneling). B01 benign backup Run key and periodic TLS traffic. P01 links to C01; P03 links to C02 through process GUID, IP and time. C03 lacks endpoint process attribution. P02/P04 are indicators only, not proof of execution. P05 uses benign consumer to simulate subscription creation.

Keep ground_truth.csv and this README out of agent input. Untagged records are background. Compare scenario-level and event-level results separately; a technique indicator alone does not establish malicious intent. Test JSON and TSV/XML separately. No EVTX or PCAP supplied.
