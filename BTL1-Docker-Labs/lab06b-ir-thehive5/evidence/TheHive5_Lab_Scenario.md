# Lab 06b — TheHive 5 Case Management Practice Scenario

1. Launch TheHive 5 (`http://localhost:9000`, `admin@thehive.local` / `secret`).
2. Create Org `CeruleanSOC` + Analyst user `btl1@cerulean.local`.
3. Create 2 Case Templates (`Phishing` & `Malware`) with PICERL tasks.
4. Create Case #1 (Phishing) -> attach `Case1_Phishing_Evidence.eml` & add observables from `Case_Observables_To_Import.csv`.
5. Create Case #2 (Malware) -> add the shared IP `203.0.113.77` & `osk.exe` SHA256 -> verify the red **Related Cases** badge links Case #1 and Case #2!
6. Build an Operational Dashboard (Case Severity Donut + Open/Closed counters), then close Case #1 as `TruePositive` (`Impact: No`).
