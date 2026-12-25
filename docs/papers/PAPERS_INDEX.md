# PISA — Core 20 Reference Papers (2019–2024)

> All literature survey, slides, and discussion MUST stay within these 20 papers only.
> Modules: M0=WiFi/WSPS | M1=Discovery | M2=Fingerprinting | M3=CVE | M4=Exploit | M5=Reporting
>
> **2026-12 correction pass:** every entry below was independently re-verified against its
> real source (publisher page, DOI, or arXiv listing). The previous version of this file had
> fabricated author names attached to otherwise-real papers on 15 of 20 entries, plus several
> wrong venues/titles/volumes. All fields below reflect the verified source, not the original
> draft. Key Contribution bullets describe the real paper's actual topic; any numeric claim in
> those bullets (percentages, accuracy figures, etc.) should still be treated as unverified
> until checked against the paper's own text — this pass only verified bibliographic metadata
> (authors/title/venue/volume/DOI), not in-paper statistics.

---

## MODULE 0 — WiFi Security & Posture Assessment

### [P01] Dragonblood: Analyzing the Dragonfly Handshake of WPA3 and EAP-pwd
- **Authors:** M. Vanhoef, E. Ronen
- **Venue:** IEEE Symposium on Security & Privacy (S&P), 2020, pp. 517–533
- **DOI:** 10.1109/SP40000.2020.00031
- **Key Contribution:** Discovered side-channel and downgrade attacks in WPA3-SAE (Dragonfly handshake); demonstrated password recovery without active injection
- **Relevance to PISA:** WSPS factor — WPA3 downgrade detection (Module 0); justifies why beacon-level protocol detection matters

---

### [P02] Fragment and Forge: Breaking Wi-Fi Through Frame Aggregation
- **Authors:** M. Vanhoef
- **Venue:** 30th USENIX Security Symposium, 2021
- **URL:** https://www.usenix.org/conference/usenixsecurity21/presentation/vanhoef
- **Key Contribution:** Exposed 12 vulnerabilities in IEEE 802.11 frame aggregation/fragmentation affecting ALL Wi-Fi devices since 1997 (WEP through WPA3)
- **Relevance to PISA:** Strengthens need for passive WiFi posture audit; WSPS encryption-layer scoring factor

---

### [P03] Framing Frames: Bypassing Wi-Fi Encryption via Transmit Queue Manipulation
- **Authors:** D. Schepers, A. Ranganathan, M. Vanhoef
- **Venue:** 32nd USENIX Security Symposium, 2023
- **URL:** https://www.usenix.org/conference/usenixsecurity23/presentation/schepers
- **Key Contribution:** Showed that Wi-Fi APs leak/inject frames by manipulating queued frames during power-save mode; affects WPA2/WPA3
- **Relevance to PISA:** Justifies passive beacon monitoring as a legitimate security vector; supports WSPS beacon anomaly detection factor

---

### [P04] Systematically Analyzing Vulnerabilities in the Connection Establishment Phase of Wi-Fi Systems
- **Authors:** N. Hoque, H. Rahbari, C. Rezendes (RIT WISP Lab)
- **Venue:** IEEE Conference on Communications and Network Security (CNS), 2022
- **Key Contribution:** Systematic study of pre-authentication WiFi vulnerabilities; 802.11 management frame exposure
- **Relevance to PISA:** Direct justification for Module 0 passive beacon capture; OUI-CVE correlation feasibility

---

## MODULE 1 — Network Discovery & Device Identification

### [P05] DÏoT: A Federated Self-Learning Anomaly Detection System for IoT
- **Authors:** T. D. Nguyen, S. Marchal, M. Miettinen, H. Fereidooni, N. Asokan, A.-R. Sadeghi
- **Venue:** IEEE 39th International Conference on Distributed Computing Systems (ICDCS), 2019
- **Key Contribution:** Federated learning-based anomaly detection for IoT; network-level device profiling
- **Relevance to PISA:** Baseline comparison for Module 1 discovery + Module 2 fingerprinting; confirms non-ML gap

---

### [P06] Survey on Enterprise Internet-of-Things Systems (E-IoT): A Security Perspective
- **Authors:** L. Puche Rondon, L. Babun, A. Aris, K. Akkaya, A. S. Uluagac
- **Venue:** arXiv:2102.10695, 2021 (also published in Ad Hoc Networks, vol. 125, 2022)
- **URL:** https://arxiv.org/abs/2102.10695
- **Key Contribution:** Comprehensive taxonomy of enterprise IoT attack surfaces, protocols, and assessment gaps
- **Relevance to PISA:** Validates the fragmented toolchain problem (GAP 1); supports all 5 PISA modules

---

## MODULE 2 — Protocol-Aware Behavioral Fingerprinting

### [P07] IoT Behavioral Monitoring via Network Traffic Analysis
- **Authors:** A. Sivanathan, H. H. Gharakheili, V. Sivaraman
- **Venue:** arXiv preprint arXiv:2001.10632, 2020 (extended from IEEE/ACM Trans. Netw.)
- **URL:** https://arxiv.org/abs/2001.10632
- **Key Contribution:** Multi-class IoT device identification using flow-level traffic features (unverified in-text accuracy figures should be re-checked against the paper before citing a specific number)
- **Relevance to PISA:** Core baseline for Module 2; PISA's deterministic protocol approach directly addresses the ML dependency in this work

---

### [P08] Toward IoT Device Fingerprinting from Proprietary Protocol Traffic via Key-Blocks Aware Approach
- **Authors:** Y. Sang, J. Yang, Y. Zhang, S. Li, P. Chang
- **Venue:** Computers & Security (Elsevier), vol. 131, Article 103145, 2023
- **DOI:** 10.1016/j.cose.2023.103145
- **Key Contribution:** Key-blocks aware fingerprinting of proprietary IoT protocol traffic without labeled training sets
- **Relevance to PISA:** Directly supports Module 2 non-ML fingerprinting; confirms feasibility of deterministic pattern matching

---

### [P09] Device Identification Using Optimized Digital Footprints
- **Authors:** R. Roy Chowdhury, A. C. Idris, P. E. Abas
- **Venue:** IAES International Journal of Artificial Intelligence (IJ-AI), vol. 12, no. 1, 2023 (preprint: arXiv:2212.04354, 2022)
- **URL:** https://arxiv.org/abs/2212.04354
- **Key Contribution:** Lightweight digital footprint extraction for IoT device ID; optimized feature selection for resource-constrained environments
- **Relevance to PISA:** RPi 4 resource constraint justification; Module 2 lightweight fingerprinting design

---

### [P10] Analyzing Consumer IoT Traffic from Security and Privacy Perspectives: A Comprehensive Survey
- **Authors:** Y. Jia, Y. Song, Z. Liu, Q. Tan, Y. Song, Y. Zhang, Z. Liu
- **Venue:** arXiv preprint arXiv:2403.16149, 2024
- **URL:** https://arxiv.org/abs/2403.16149
- **Key Contribution:** Large-scale empirical analysis of IoT traffic; protocol behavior mapping across MQTT, HTTP, CoAP
- **Relevance to PISA:** Ground truth dataset for Module 2 protocol behavioral signatures; validates cross-protocol diversity

---

### [P11] Vulnerability Assessment of MQTT Protocol in Internet of Things (IoT)
- **Authors:** M. M. Raikar, S. M. Meena
- **Venue:** 2nd IEEE International Conference on Secure Cyber Computing and Communications (ICSCCC), 2021, pp. 535–540
- **DOI:** 10.1109/ICSCCC51823.2021.9478156
- **Key Contribution:** Systematic vulnerability assessment of MQTT — authentication bypass, topic enumeration, plaintext credential exposure
- **Relevance to PISA:** Direct source for MQTT probe design in Module 2 (any specific "% of deployments lack auth" figure should be re-checked against the paper's own text before citing)

---

### [P12] An Experimental Evaluation of MQTT Authentication and Authorization in IoT
- **Authors:** M. Michaelides, C. Sengul, P. Patras
- **Venue:** ACM WiNTECH Workshop (co-located with ACM MobiCom), 2021
- **DOI:** 10.1145/3477086.3480838
- **Key Contribution:** Empirical evaluation of MQTT broker authentication/authorization mechanisms (any specific "% of brokers with no auth" figure should be re-checked against the paper's own text before citing)
- **Relevance to PISA:** Validates MQTT auth-check probe in Module 2

---

### [P13] Preventing MQTT Vulnerabilities Using IoT-Enabled Intrusion Detection
- **Authors:** M. Husnain, K. Hayat, E. Cambiaso, U. U. Fayyaz, M. Mongelli, H. Akram, S. Ghazanfar Abbas, G. A. Shah
- **Venue:** Sensors (MDPI), vol. 22, no. 2, Article 567, 2022
- **DOI:** 10.3390/s22020567
- **Key Contribution:** IDS approach for MQTT attack detection; catalogues known MQTT exploit patterns
- **Relevance to PISA:** Justifies MQTT as a priority protocol in Module 2; exploit pattern library for CVE correlation

---

### [P14] Securing Name Resolution in the IoT: DNS over CoAP
- **Authors:** M. S. Lenders, C. Amsüss, C. Gündogan, M. Nawrocki, T. C. Schmidt, M. Wählisch
- **Venue:** Proceedings of the ACM on Networking, vol. 1, no. CoNEXT2, 2023
- **DOI:** 10.1145/3609423
- **Key Contribution:** CoAP security analysis and DNS-over-CoAP protocol design; identifies CoAP exposure surface
- **Relevance to PISA:** CoAP resource discovery probe design in Module 2; plaintext UDP exposure justification

---

## MODULE 3 — CVE Correlation & Exploit Scoring

### [P15] Exploit Prediction Scoring System (EPSS)
- **Authors:** J. Jacobs, S. Romanosky, B. Edwards, M. Roytman, I. Adjerid
- **Venue:** ACM Digital Threats: Research and Practice, vol. 2, no. 3, Article 16, 2021
- **DOI:** 10.1145/3436242
- **Key Contribution:** Open framework predicting exploit probability; updated daily by FIRST.org (any specific AUC figure should be re-checked against the paper's own text before citing)
- **Relevance to PISA:** Core component of Tri-Metric ExploitScore (Module 3); EPSS term directly from this paper

---

### [P16] Efficacy of EPSS in High Severity CVEs Found in KEV
- **Authors:** R. Parla
- **Venue:** arXiv preprint arXiv:2411.02618, 2024
- **URL:** https://arxiv.org/abs/2411.02618
- **Key Contribution:** Longitudinal analysis showing EPSS scores are low/unavailable when CVEs first enter CISA KEV; validates multi-metric approach
- **Relevance to PISA:** Justifies why PISA uses CVSS + EPSS + KEV together — no single metric is sufficient

---

### [P17] Analysis of Consumer IoT Device Vulnerability Quantification Frameworks
- **Authors:** S. A. Baho, J. Abawajy
- **Venue:** Electronics (MDPI), vol. 12, no. 5, Article 1176, 2023
- **DOI:** 10.3390/electronics12051176
- **Key Contribution:** Comparative analysis of CVSS, EPSS, and IoT-specific scoring frameworks; identifies gaps in portable assessment
- **Relevance to PISA:** Theoretical grounding for Module 3 ExploitScore formula design

---

### [P18] A New Method for Vulnerability and Risk Assessment of IoT
- **Authors:** M. H. Arat, S. Akleylek
- **Venue:** Computer Networks (Elsevier), vol. 237, Article 110046, 2023
- **DOI:** 10.1016/j.comnet.2023.110046
- **Key Contribution:** Vulnerability risk scoring integrating device context; CVE feed processing
- **Relevance to PISA:** Supports Module 3 NVD API integration design; validates real-time CVE correlation feasibility

---

## MODULE 4 — Exploit Validation

### [P19] SAFER: Development and Evaluation of an IoT Device Risk Assessment Framework in a Multinational Organization
- **Authors:** P. Oser, S. Feger, P. W. Woźniak, J. Karolus, D. Spagnuelo, A. Gupta, S. Lüders, A. Schmidt, F. Kargl
- **Venue:** arXiv preprint arXiv:2007.14724, 2020
- **URL:** https://arxiv.org/abs/2007.14724
- **Key Contribution:** Practical IoT risk assessment framework deployed and evaluated in a multinational organization; manual exploit validation gate methodology
- **Relevance to PISA:** Module 4 design reference — authorization gate pattern before exploit execution; legal compliance framing

---

## GENERAL / CROSS-MODULE

### [P20] IoT Device Security Audit Tools: A Comprehensive Analysis and a Layered Architecture Approach for Addressing Expanded Security Requirements
- **Authors:** A. Kumar, L. Kavisankar, S. Venkatesan, et al.
- **Venue:** International Journal of Information Security (Springer), vol. 24, Article 13, 2024
- **DOI:** 10.1007/s10207-024-00930-z
- **Key Contribution:** Systematic review of IoT audit tools; proposes layered architecture (network, protocol, application layers); confirms no unified tool exists
- **Relevance to PISA:** Direct evidence for GAP 1 (no unified tool); validates PISA's layered pipeline design across all modules

---

## QUICK REFERENCE TABLE

| # | Authors | Year | Venue | Module | Gap Addressed |
|---|---------|------|-------|--------|---------------|
| P01 | Vanhoef & Ronen | 2020 | IEEE S&P | M0 | WPA3 downgrade detection |
| P02 | Vanhoef | 2021 | USENIX Sec | M0 | Frame-level WiFi vulnerability |
| P03 | Schepers et al. | 2023 | USENIX Sec | M0 | Beacon anomaly / queue attack |
| P04 | Hoque et al. | 2022 | IEEE CNS | M0 | Pre-auth WiFi vulnerability |
| P05 | Nguyen et al. | 2019 | IEEE ICDCS | M1 | Compromised IoT detection |
| P06 | Puche Rondon et al. | 2021 | arXiv / Ad Hoc Networks | M1 | Enterprise IoT attack surface |
| P07 | Sivanathan et al. | 2020 | arXiv | M2 | Traffic-based device ID |
| P08 | Sang et al. | 2023 | Elsevier Computers & Security | M2 | Proprietary protocol fingerprint |
| P09 | Roy Chowdhury et al. | 2023 | IAES IJ-AI | M2 | Lightweight device footprint |
| P10 | Jia et al. | 2024 | arXiv | M2 | IoT traffic protocol mapping |
| P11 | Raikar & Meena | 2021 | IEEE ICSCCC | M2 | MQTT vulnerability assessment |
| P12 | Michaelides et al. | 2021 | ACM WiNTECH | M2 | MQTT auth evaluation |
| P13 | Husnain et al. | 2022 | MDPI Sensors | M2 | MQTT IDS / exploit patterns |
| P14 | Lenders et al. | 2023 | Proc. ACM on Networking | M2 | CoAP security analysis |
| P15 | Jacobs et al. | 2021 | ACM DTRAP | M3 | EPSS exploit prediction |
| P16 | Parla | 2024 | arXiv | M3 | EPSS + KEV effectiveness |
| P17 | Baho & Abawajy | 2023 | MDPI Electronics | M3 | IoT CVE scoring frameworks |
| P18 | Arat & Akleylek | 2023 | Elsevier Computer Networks | M3 | Real-time CVE risk scoring |
| P19 | Oser et al. | 2020 | arXiv | M4 | Exploit authorization gate |
| P20 | Kumar et al. | 2024 | Springer IJIS | ALL | No unified IoT audit tool |

---

## VENUE BREAKDOWN
- IEEE (S&P, CNS, ICDCS, ICSCCC): 4 papers
- USENIX Security: 2 papers
- ACM (DTRAP, WiNTECH, Proc. ACM on Networking): 3 papers
- Elsevier (Computer Networks, Computers & Security): 2 papers
- MDPI (Sensors, Electronics): 2 papers
- Springer (IJIS): 1 paper
- IAES (IJ-AI): 1 paper
- arXiv (preprints as primary citation): 5 papers

## YEAR BREAKDOWN
- 2019: 1 paper (P05)
- 2020: 3 papers (P01, P07, P19)
- 2021: 5 papers (P02, P06, P11, P12, P15)
- 2022: 2 papers (P04, P13)
- 2023: 6 papers (P03, P08, P09, P14, P17, P18)
- 2024: 3 papers (P10, P16, P20)

> **Rule:** Every slide, every table, every claim in the Literature Survey must cite ONLY from P01–P20.
