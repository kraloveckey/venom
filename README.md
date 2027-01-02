# Venom Information Security Collection

<h1 align="center">
  <a href="https://github.com/kraloveckey/venom"><img src=".assets/venom-logo.png" width=200 height=185 alt="Venom Information Security Collection"></a>
</h1>

> [!IMPORTANT]
> The collection of awesome software, tools, libraries, documents, books, resources and cool stuff about information security, penetration testing and offensive cybersecurity.

[`Information security (or InfoSec)`](https://en.wikipedia.org/wiki/Information_security) is the practice of protecting information by mitigating information risks. It is part of information risk management. It typically involves preventing or reducing the probability of unauthorized/inappropriate access to data, or the unlawful use, disclosure, disruption, deletion, corruption, modification, inspection, recording, or devaluation of information. It also involves actions intended to reduce the adverse impacts of such incidents. Information security's primary focus is the balanced protection of the confidentiality, integrity, and availability of data while maintaining a focus on efficient policy implementation, all without hampering organization productivity.

[`Penetration testing (or PenTesting)`](https://en.wikipedia.org/wiki/Penetration_test) is the practice of launching authorized, simulated attacks against computer systems and their physical infrastructure to expose potential security weaknesses and vulnerabilities. The purpose of this simulated attack is to identify any weak spots in a system's defenses which attackers could take advantage of. This is like a bank hiring someone to dress as a burglar and try to break into their building and gain access to the vault. If the 'burglar' succeeds and gets into the bank or the vault, the bank will gain valuable information on how they need to tighten their security measures. Should you discover a vulnerability, please follow [this guidance](https://kb.cert.org/vuls/guidance/) to report it responsibly.

> [!TIP]
> ### 🦊 [Fox Cheat Sheet – Penetration Testing & Red Team Playbooks](https://github.com/kraloveckey/fox)
> Looking for hands-on offensive commands, field notes, and exploitation workflows? Explore my companion repository **[`kraloveckey/fox`](https://github.com/kraloveckey/fox)** – a practical offensive security reference featuring:
> * **70+ Deep-Dive Technical Guides & Playbooks** covering Red Teaming, C2 & EDR Internals, Active Directory & ADCS, Linux & Windows Privilege Escalation, Container Breakouts, Reverse Engineering, Modern Web & API Exploitation, Cloud, Kubernetes & CI/CD Supply Chain, Wireless & Hardware Security, and AI/LLM Pentesting.
> * **Ready-to-Use Command Cheat Sheets & Bug Bounty One-Liners** for reconnaissance, enumeration, exploitation, network pivoting (`Ligolo-ng`, `Chisel`), lateral movement, and password cracking.

------

> [!IMPORTANT]
> Your contributions and suggestions are heartily welcome. Please check the [Contribution Guidelines](CONTRIBUTING.md) before submitting an issue or pull request (all additions must follow **alphabetical order**).

------

## Overview

- [Venom Information Security Collection](#venom-information-security-collection)
  - [Overview](#overview)
- [TOOLS AND RESOURCES](#tools-and-resources)
  - [AI / LLM Security](#ai--llm-security)
  - [Analysis Tools](#analysis-tools)
  - [Anonymity / Tor Tools](#anonymity--tor-tools)
  - [Anti-virus Evasion Tools](#anti-virus-evasion-tools)
  - [Cloud Platform and Security](#cloud-platform-and-security)
  - [Collaboration Tools](#collaboration-tools)
  - [CTF Tools / Resources / Courses](#ctf-tools--resources--courses)
  - [Databases](#databases)
  - [Datastores](#datastores)
  - [DevSecOps](#devsecops)
  - [Emails](#emails)
  - [Endpoint](#endpoint)
    - [Anti-Virus / Anti-Malware](#anti-virus--anti-malware)
    - [Authentication](#authentication)
    - [Configuration Management](#configuration-management)
    - [Forensics](#forensics)
    - [Mobile / Android / iOS](#mobile--android--ios)
    - [Sandboxing / Isolation](#sandboxing--isolation)
  - [Exfiltration Tools](#exfiltration-tools)
  - [Exploit Development Tools](#exploit-development-tools)
  - [Hash Cracking Tools](#hash-cracking-tools)
  - [Hex Editors](#hex-editors)
  - [Incident Response](#incident-response)
  - [Intentionally Vulnerable Systems](#intentionally-vulnerable-systems)
  - [Multi-paradigm Frameworks](#multi-paradigm-frameworks)
  - [Network](#network)
    - [Anti-Spam](#anti-spam)
    - [DDoS Tools](#ddos-tools)
    - [Firewall](#firewall)
    - [Honey Pot / Honey Net](#honey-pot--honey-net)
    - [IDS / IPS / Host IDS / Host IPS](#ids--ips--host-ids--host-ips)
    - [IP](#ip)
    - [Monitoring / Logging / Event Management](#monitoring--logging--event-management)
    - [Network Reconnaissance Tools](#network-reconnaissance-tools)
    - [Network Traffic Replay and Editing Tools](#network-traffic-replay-and-editing-tools)
    - [Network Vulnerability Scanners](#network-vulnerability-scanners)
    - [Protocol Analyzers / Sniffers](#protocol-analyzers--sniffers)
    - [Proxies and Machine-in-the-Middle (MITM) Tools](#proxies-and-machine-in-the-middle-mitm-tools)
    - [Transport Layer Security Tools](#transport-layer-security-tools)
    - [VPN](#vpn)
    - [Wireless Network Tools](#wireless-network-tools)
  - [Open Sources Intelligence (OSINT)](#open-sources-intelligence-osint)
    - [Dorking tools](#dorking-tools)
    - [Email, phone search and analysis tools](#email-phone-search-and-analysis-tools)
    - [Metadata harvesting and analysis](#metadata-harvesting-and-analysis)
    - [Network device discovery tools](#network-device-discovery-tools)
    - [OSINT Online Resources](#osint-online-resources)
    - [Source code repository searching tools](#source-code-repository-searching-tools)
    - [Web application and resource analysis tools](#web-application-and-resource-analysis-tools)
  - [Operating Systems](#operating-systems)
    - [Linux](#linux)
      - [Linux Online Resources](#linux-online-resources)
    - [macOS](#macos)
    - [Online Operating Systems Resources](#online-operating-systems-resources)
    - [Operating System Distributions](#operating-system-distributions)
    - [Windows](#windows)
  - [Penetration Testing](#penetration-testing)
    - [Additional Penetration Tools](#additional-penetration-tools)
    - [Online Penetration Testing Resources](#online-penetration-testing-resources)
    - [Passwords](#passwords)
    - [Penetration Testing Report Templates](#penetration-testing-report-templates)
  - [Physical Access Tools](#physical-access-tools)
  - [Preparedness Training and Wargaming](#preparedness-training-and-wargaming)
  - [Reverse Engineering](#reverse-engineering)
  - [Samba Enumerating](#samba-enumerating)
  - [Sharing](#sharing)
  - [Social Engineering](#social-engineering)
  - [Static Analyzers](#static-analyzers)
  - [Steganography Tools](#steganography-tools)
  - [Threat Hunting](#threat-hunting)
  - [Threat Intelligence](#threat-intelligence)
  - [Vulnerability Databases](#vulnerability-databases)
  - [Web](#web)
    - [Web Accessible Source Code Ripping Tools](#web-accessible-source-code-ripping-tools)
    - [Web Application Firewall](#web-application-firewall)
    - [Web Exploitation](#web-exploitation)
    - [Web File Inclusion Tools](#web-file-inclusion-tools)
    - [Web Injection Tools](#web-injection-tools)
    - [Web Path Discovery / Bruteforcing Tools](#web-path-discovery--bruteforcing-tools)
    - [Web Proxies Intercepting](#web-proxies-intercepting)
    - [Web Reconnaissance Tools](#web-reconnaissance-tools)
    - [Web Shells / C2 Frameworks](#web-shells--c2-frameworks)
    - [Web Subdomains](#web-subdomains)
    - [Web Vulnerability Scanners](#web-vulnerability-scanners)
  - [Web Servers](#web-servers)
  - [Zero Trust](#zero-trust)
  - [Useful Resources](#useful-resources)
    - [Documents / Images](#documents--images)
    - [Security Awesome Lists](#security-awesome-lists)
    - [Other Lists](#other-lists)
  - [Other](#other)
  - [Contributing](#contributing)

------

# TOOLS AND RESOURCES

## AI / LLM Security

See also *[`Awesome AI Security`](https://github.com/ottosulin/awesome-ai-security)* – A curated list of AI and LLM security resources.

See also *[`Awesome Prompt Injection`](https://github.com/Joe-B-Security/awesome-prompt-injection)* – Resources for understanding, detecting, and mitigating prompt injection vulnerabilities in AI/ML models.

**[`^        back to top        ^`](#overview)**

* [`Augustus`](https://github.com/praetorian-inc/augustus) – Open-source LLM vulnerability scanner written in Go for testing adversarial prompt injection and jailbreaks at scale.
* [`Counterfit`](https://github.com/Azure/counterfit) – Command-line automation tool for assessing the security of machine learning systems against adversarial attacks.
* [`Garak`](https://github.com/NVIDIA/garak) – LLM vulnerability scanner probing for hallucination, data leakage, prompt injection, toxicity, and jailbreaks.
* [`leaked-system-prompts`](https://github.com/jujumilk3/leaked-system-prompts) – Collection of leaked system prompts from widely used LLM-based services.
* [`OWASP Top 10 for Large Language Model Applications`](https://genai.owasp.org/) – Standard awareness guide and threat taxonomy for developers and security teams deploying LLM and GenAI applications.
* [`PentestGPT`](https://github.com/GreyDGL/PentestGPT) – LLM-empowered automated penetration testing assistant guiding enumeration, reasoning, and exploitation workflows.
* [`Promptfoo`](https://github.com/promptfoo/promptfoo) – Open-source CLI and library for LLM red teaming, prompt injection scanning, and automated security evaluations.
* [`PyRIT`](https://github.com/Azure/PyRIT) – Python Risk Identification Tool for generative AI systems developed by Microsoft's AI Red Team.

------

## Analysis Tools

**[`^        back to top        ^`](#overview)**

* [`CyberChef`](https://gchq.github.io/CyberChef/) – The Cyber Swiss Army Knife – a web app for encryption, encoding, compression and data analysis.
* [`DocBleach`](https://github.com/docbleach/DocBleach) – An open-source Content Disarm & Reconstruct software sanitizing Office, PDF and RTF Documents.
* [`ExifTool`](https://exiftool.org/) – Platform-independent Perl library plus a command-line application for reading, writing and editing meta information in a wide variety of files.
* [`Hachoir`](https://hachoir.readthedocs.io/) – Python library to view and edit a binary stream as tree of fields and tools for metadata extraction.
* [`Kaitai Struct`](https://kaitai.io/) – File formats and network protocols dissection language and web IDE, generating parsers in C++, C#, Java, JavaScript, Perl, PHP, Python, Ruby.
* [`MultiScanner`](https://github.com/mitre/multiscanner) – File analysis framework written in Python that assists in evaluating a set of files by automatically running a suite of tools against them.
* [`PDFFields Remove PDF Metadata`](https://www.pdffields.com/remove-pdf-metadata) – Client-side PDF metadata and hidden property scrubber that runs locally in the browser without uploading files.
* [`peepdf`](https://eternal-todo.com/tools/peepdf-pdf-analysis-tool) – Python tool to explore PDF files in order to find out if the file can be harmful or not.
* [`pompelmi`](https://github.com/pompelmi/pompelmi) – Open-source route-level upload security for Node.js teams that need to inspect untrusted files before disk, object storage, previews, or downstream parsers. Scans files before storage to detect malware, MIME spoofing, and risky archives.
* [`Posh-VirusTotal`](https://github.com/darkoperator/Posh-VirusTotal) – PowerShell interface to VirusTotal.com APIs.
* [`python-sandboxapi`](https://github.com/InQuest/python-sandboxapi) – Minimal, consistent Python API for building integrations with malware sandboxes.
* [`Veles`](https://codisec.com/veles/) – Binary data visualization and analysis tool.

------

## Anonymity / Tor Tools

See also *[`Awesome Tor`](https://github.com/ajvb/awesome-tor)* – A list of awesome Tor related projects, articles, and resources.

**[`^        back to top        ^`](#overview)**

* [`dos-over-tor`](https://github.com/skizap/dos-over-tor) – Proof of concept denial of service over Tor stress test tool.
* [`I2P`](https://geti2p.net/) – The Invisible Internet Project.
* [`kalitorify`](https://github.com/brainfuckSec/kalitorify) – Transparent proxy through Tor for Kali Linux OS.
* [`Metadata Anonymization Toolkit (MAT)`](https://0xacab.org/jvoisin/mat2) – Metadata removal tool, supporting a wide range of commonly used file formats, written in Python3.
* [`Nipe`](https://github.com/GouveaHeitor/nipe) – Script to redirect all traffic from the machine to the Tor network.
* [`OnionBalance`](https://onionbalance.readthedocs.io/) – Provides load-balancing while also making Onion services more resilient and reliable by eliminating single points-of-failure.
* [`OnionScan`](https://onionscan.org/) – Tool for investigating the Dark Web by finding operational security issues introduced by Tor hidden service operators.
* [`Tor`](https://www.torproject.org/) – Free software and onion routed overlay network that helps you defend against traffic analysis.
* [`Vanguards`](https://github.com/mikeperry-tor/vanguards) – Version 3 Onion service guard discovery attack mitigation script.
* [`What Every Browser Knows About You`](http://webkay.robinlinus.com/) – Comprehensive detection page to test your own Web browser's configuration for privacy and identity leaks.

------

## Anti-virus Evasion Tools

**[`^        back to top        ^`](#overview)**

* [`AntiVirus Evasion Tool (AVET)`](https://github.com/govolution/avet) – Post-process exploits containing executable files targeted for Windows machines to avoid being recognized by antivirus software.
* [`CarbonCopy`](https://github.com/paranoidninja/CarbonCopy) – Tool that creates a spoofed certificate of any online website and signs an Executable for AV evasion.
* [`Hyperion`](http://nullsecurity.net/tools/binary.html) – Runtime encryptor for 32-bit portable executables ("PE `.exe`s").
* [`peCloakCapstone`](https://github.com/v-p-b/peCloakCapstone) – Multi-platform fork of the `peCloak.py` automated malware antivirus evasion tool.
* [`Shellter`](https://www.shellterproject.com/) – Dynamic shellcode injection tool, and the first truly dynamic PE infector ever created.
* [`UniByAv`](https://github.com/Mr-Un1k0d3r/UniByAv) – Simple obfuscator that takes raw shellcode and generates Anti-Virus friendly executables by using a brute-forcable, 32-bit XOR key.
* [`Veil`](https://www.veil-framework.com/) – Generate metasploit payloads that bypass common anti-virus solutions.

------

## Cloud Platform and Security

See also *[`HackingThe.cloud`](https://hackingthe.cloud/)*.

**[`^        back to top        ^`](#overview)**

* [`Aaia`](https://github.com/rams3sh/Aaia) – Helps in visualizing AWS IAM and Organizations in a graph format with help of Neo4j.
* [`Cloud Container Attack Tool (CCAT)`](https://rhinosecuritylabs.com/aws/cloud-container-attack-tool/) – Tool for testing security of container environments.
* [`CloudHunter`](https://github.com/belane/CloudHunter) – Looks for AWS, Azure and Google cloud storage buckets and lists permissions for vulnerable buckets.
* [`Cloudsplaining`](https://cloudsplaining.readthedocs.io/) – Identifies violations of least privilege in AWS IAM policies and generates a pretty HTML report with a triage worksheet.
* [`cloudsploit`](https://github.com/aquasecurity/cloudsploit) – An open-source project designed to allow detection of security risks in cloud infrastructure accounts, including: Amazon Web Services (AWS), Microsoft Azure, Google Cloud Platform (GCP), Oracle Cloud Infrastructure (OCI), and GitHub. These scripts are designed to return a series of potential misconfigurations and security risks.
* [`Consul`](https://consul.io/) – Solution to connect and configure applications across dynamic, distributed infrastructure.
* [`Cortex`](https://cortexmetrics.io/) – Provides horizontally scalable, highly available, multi-tenant, long term storage for Prometheus.
* [`Endgame`](https://endgame.readthedocs.io/) – AWS Pentesting tool that lets you use one-liner commands to backdoor an AWS account's resources with a rogue AWS account.
* [`Falco`](https://falco.org/) – Behavioral activity monitor designed to detect anomalous activity in containerized applications, hosts, and network packet flows.
* [`GCPBucketBrute`](https://github.com/RhinoSecurityLabs/GCPBucketBrute) – Script to enumerate Google Storage buckets, determine what access you have to them, and determine if they can be privilege escalated.
* [`GraphRunner`](https://github.com/dafthack/GraphRunner) – Post-exploitation toolset for interacting with the Microsoft Graph API during Entra ID and Microsoft 365 assessments.
* [`gVisor`](https://github.com/google/gvisor) – Application kernel that implements a substantial portion of the Linux system surface to provide an isolation boundary.
* [`Istio`](https://istio.io/) – Open platform for providing a uniform way to integrate microservices, manage traffic flow, and enforce policies.
* [`Jaeger`](https://www.jaegertracing.io/) – Distributed tracing platform backend used for monitoring and troubleshooting microservices-based distributed systems.
* [`k-rail`](https://github.com/cruise-automation/k-rail) – Workload policy enforcement tool for Kubernetes.
* [`Kata Containers`](https://katacontainers.io/) – Secure container runtime with lightweight virtual machines.
* [`kube-forensics`](https://github.com/keikoproj/kube-forensics) – Dumps the current state of a running pod and all its containers for off-line forensic analysis.
* [`kubernetes-event-exporter`](https://github.com/opsgenie/kubernetes-event-exporter) – Allows exporting Kubernetes events to various outputs.
* [`Kubescape`](https://github.com/kubescape/kubescape) – Open-source Kubernetes security platform providing risk analysis, compliance scanning, and RBAC visualization.
* [`KubeSec`](https://kubesec.io/) – Static analyzer of Kubernetes manifests.
* [`Kyverno`](https://kyverno.io/) – Policy engine designed for Kubernetes.
* [`Linkerd`](https://linkerd.io/) – Ultra light Kubernetes-specific service mesh.
* [`Managed Kubernetes Inspection Tool (MKIT)`](https://github.com/darkbitio/mkit) – Query and validate security-related configuration settings of managed Kubernetes clusters.
* [`OpenTelemetry`](https://opentelemetry.io/) – Observability framework for cloud-native software.
* [`Pacu`](https://github.com/RhinoSecurityLabs/pacu) – Open-source AWS exploitation framework designed for offensive cloud security testing.
* [`Peirates`](https://github.com/inguardians/peirates) – Kubernetes penetration testing tool focused on service account token abuse, privilege escalation, and cluster takeover.
* [`PMapper (Principal Mapper)`](https://github.com/nccgroup/PMapper) – Evaluate IAM permissions in AWS.
* [`Polaris`](https://polaris.docs.fairwinds.com/) – Validates Kubernetes best practices.
* [`Prometheus`](https://prometheus.io/) – Open-source systems monitoring and alerting toolkit.
* [`Prowler`](https://github.com/prowler-cloud/prowler) – Open-source security assessment, auditing, hardening, and compliance tool for AWS, Azure, GCP, and Kubernetes.
* [`ROADtools`](https://github.com/dirkjanm/ROADtools) – Framework for enumerating, exploring, and auditing Microsoft Entra ID (Azure AD) environments.
* [`Scout Suite`](https://github.com/nccgroup/ScoutSuite) – Open source multi-cloud security-auditing tool.
* [`Sealed Secrets`](https://github.com/bitnami-labs/sealed-secrets) – Kubernetes controller and tool for one-way encrypted Secrets.
* [`Zipkin`](https://zipkin.io/) – Distributed tracing system backend.

------

## Collaboration Tools

**[`^        back to top        ^`](#overview)**

* [`cset`](https://github.com/cisagov/cset) – A free software tool that guides users through a step-by-step process to collect facility-specific information addressing topics such as hardware, software, administrative policies, and user obligations. It then compares that information to relevant security standards and regulations, assesses overall compliance, and provides appropriate recommendations for improving cybersecurity posture. The tool pulls its recommendations from a collection of the best available cybersecurity standards, guidelines, and practices. Where appropriate, recommendations are linked to a set of actions that can be applied to enhance cybersecurity controls.
* [`Darkmoon`](https://github.com/ASCIT31/Dark-Moon) – Open source (GPL-3.0) autonomous AI penetration testing platform covering web, API, Active Directory and Kubernetes, orchestrating 80+ offensive tools as an MCP host with proof of exploitation and a local privacy gateway (the LLM never sees real IPs or credentials).
* [`Dradis`](https://dradisframework.com) – Open-source reporting and collaboration tool for IT security professionals.
* [`Lair`](https://github.com/lair-framework/lair/wiki) – Reactive attack collaboration framework and web application built with meteor.
* [`Pentest Collaboration Framework (PCF)`](https://gitlab.com/invuls/pentest-projects/pcf) – Open source, cross-platform, and portable toolkit for automating routine pentest processes with a team.
* [`Reconmap`](https://reconmap.org/) – Open-source collaboration platform for InfoSec professionals that streamlines the pentest process.
* [`RedELK`](https://github.com/outflanknl/RedELK) – Track and alarm about Blue Team activities while providing better usability in long term offensive operations.
* [`sysreptor`](https://github.com/Syslifters/sysreptor) – A customizable and powerful penetration testing reporting platform for offensive security professionals. Simplify, customize, and automate your pentest reports with ease.

------

## CTF Tools / Resources / Courses

See also *[`Awesome CTF`](https://github.com/apsdehal/awesome-ctf)* – A curated list of CTF frameworks, libraries, resources and software.

See also *[`Awesome Cyber Skills`](https://github.com/joe-shenouda/awesome-cyber-skills)* – A curated list of hacking environments where you can train your cyber skills legally and safely.

**[`^        back to top        ^`](#overview)**

* [`Arizona Cyber Warfare Range`](http://azcwr.org/) – 24x7 live fire exercises for beginners through real world operations; capability for upward progression into the real world of cyber warfare.
* [`Ciphey`](https://github.com/ciphey/ciphey) – Automated decryption tool using artificial intelligence and natural language processing.
* [`CTF Field Guide`](https://trailofbits.github.io/ctf/) – Everything you need to win your next CTF competition.
* [`Cybrary`](http://cybrary.it) – Free courses in ethical hacking and advanced penetration testing. Advanced penetration testing courses are based on the book 'Penetration Testing for Highly Secured Environments'.
* [`Hack The Box`](https://www.hackthebox.com/) – An online cybersecurity training platform allowing IT professionals to advance their ethical hacking skills and be part of a worldwide community.
* [`Offensive Security Training`](https://www.offensive-security.com/information-security-training/) – Training from BackTrack/Kali developers.
* [`Open Security Training`](http://opensecuritytraining.info/) – Training material for computer security classes.
* [`OverTheWire War Games`](https://overthewire.org/wargames/bandit/bandit0.html) – The wargames offered by the OverTheWire community can help you to learn and practice security concepts in the form of fun-filled games.
* [`Roppers Academy Training`](https://www.hoppersroppers.org/training.html) – Free courses on computing and security fundamentals designed to train a beginner to crush their first CTF.
* [`RsaCtfTool`](https://github.com/Ganapati/RsaCtfTool) – Decrypt data enciphered using weak RSA keys, and recover private keys from public keys using a variety of automated attacks.
* [`SANS Security Training`](https://www.sans.org/) – Computer Security Training & Certification.
* [`shellpop`](https://github.com/0x00-0x00/shellpop) – Easily generate sophisticated reverse or bind shell commands to help you save time during penetration tests.
* [`TryHackMe`](https://tryhackme.com/) – Online platform for learning cyber security, using hands-on exercises and labs.

------

## Databases

**[`^        back to top        ^`](#overview)**

* [`PGTune`](https://github.com/le0pard/pgtune) – Tuning PostgreSQL config by your hardware.

------

## Datastores

**[`^        back to top        ^`](#overview)**

* [`acra`](https://github.com/cossacklabs/acra) – Database security suite: proxy for data protection with transparent "on the fly" data encryption, data masking and tokenization, SQL firewall (SQL injections prevention), intrusion detection system.
* [`aliasvault`](https://github.com/aliasvault/aliasvault) – Privacy-first password manager with built-in email aliasing. Fully encrypted and self-hostable.
* [`aws-vault`](https://github.com/99designs/aws-vault) – Store AWS credentials in the OSX Keychain or an encrypted file.
* [`blackbox`](https://github.com/StackExchange/blackbox) – Safely store secrets in a VCS repo using GPG.
* [`chamber`](https://github.com/segmentio/chamber) – Store secrets using AWS KMS and SSM Parameter Store.
* [`confidant`](https://github.com/lyft/confidant) – Stores secrets in AWS DynamoDB, encrypted at rest and integrates with IAM.
* [`credstash`](https://github.com/fugue/credstash) – Store secrets using AWS KMS and DynamoDB.
* [`databunker`](https://databunker.org/) – Databunker is an address book on steroids for storing personal data. GDPR and encryption are out of the box.
* [`dotgpg`](https://github.com/ConradIrwin/dotgpg) – A tool for backing up and versioning your production secrets or shared passwords securely and easily.
* [`LunaSec`](https://github.com/lunasec-io/lunasec) – Database for PII with automatic encryption/tokenization, sandboxed components for handling data, and centralized authorization controls.
* [`nextcloud`](https://github.com/nextcloud) – A safe home for all your data.
* [`passbolt`](https://www.passbolt.com/) – The password manager your team was waiting for. Free, open source, extensible, based on OpenPGP.
* [`passpie`](https://github.com/marcwebbie/passpie) – Multiplatform command-line password manager.
* [`pwndrop`](https://github.com/kgretzky/pwndrop) – Self-deployable file hosting service for red teamers, allowing to easily upload and share payloads over HTTP and WebDAV.
* [`redoctober`](https://github.com/cloudflare/redoctober) – Server for two-man rule style file encryption and decryption.
* [`Safe`](https://github.com/starkandwayne/safe) – A Vault CLI that makes reading from and writing to the Vault easier to do.
* [`Sops`](https://github.com/mozilla/sops) – An editor of encrypted files that supports YAML, JSON and BINARY formats and encrypts with AWS KMS and PGP.
* [`TeamPass`](https://github.com/nilsteampassnet/TeamPass) – A Collaborative Passwords Manager solution installed On-Premise.
* [`Vault`](https://www.vaultproject.io/) – An encrypted datastore secure enough to hold environment and application secrets.

------

## DevSecOps

See also *[`Awesome DevSecOps`](https://github.com/devsecops/awesome-devsecops)* – A curated list of DevSecOps tools and resources.

See also *[`Awesome CI/CD Attacks`](https://github.com/TupleType/awesome-cicd-attacks)* – Practical resources for offensive CI/CD security research.

See also *[`Awesome Fuzzing`](https://github.com/secfigo/Awesome-Fuzzing)* – A curated list of fuzzing resources and tools.

**[`^        back to top        ^`](#overview)**

* [`AllStar`](https://github.com/ossf/allstar) – GitHub App installed on organizations or repositories to set and enforce security policies.
* [`Ansible Lockdown`](https://ansiblelockdown.io/) – Curated collection of information security themed Ansible roles.
* [`Atheris`](https://pypi.org/project/atheris/) – Coverage-guided Python fuzzing engine.
* [`Bane`](https://github.com/genuinetools/bane) – Custom and better AppArmor profile generator for Docker containers.
* [`Checkov`](https://www.checkov.io/) – Static analysis for Terraform to help detect CIS policy violations.
* [`Chef InSpec`](https://www.chef.io/products/chef-inspec) – Language for describing security and compliance rules.
* [`Cilium`](https://cilium.io/) – Open source software for transparently securing the network connectivity between application services.
* [`Clair`](https://github.com/coreos/clair) – Static analysis tool to probe for vulnerabilities in application container images.
* [`CodeQL`](https://securitylab.github.com/tools/codeql) – Discover vulnerabilities across a codebase by performing queries against code.
* [`Conftest`](https://conftest.dev/) – Utility to help you write tests against structured configuration data.
* [`DefectDojo`](https://www.defectdojo.org/) – Application vulnerability management tool built for DevOps.
* [`Dependency Combobulator`](https://github.com/apiiro/combobulator) – Framework to detect and prevent dependency confusion leakage.
* [`Dependency Radar`](https://github.com/phil-on1407/dependency-radar) – Local-first dependency scanner tracing vulnerable lockfiles.
* [`DynamoRIO`](https://dynamorio.org/) – Runtime code manipulation system.
* [`DynInst`](https://dyninst.org/dyninst) – Tools for binary instrumentation, analysis, and modification.
* [`Egalito`](https://egalito.org/) – Binary recompiler and instrumentation framework.
* [`FuzzBench`](https://google.github.io/fuzzbench/) – Free service that evaluates fuzzers.
* [`Gauntlt`](http://gauntlt.org/) – Pentest applications during routine continuous integration build pipelines.
* [`Git Secrets`](https://github.com/awslabs/git-secrets) – Prevents you from committing passwords and other sensitive information.
* [`git-crypt`](https://www.agwa.name/projects/git-crypt/) – Transparent file encryption in git.
* [`Grafeas`](https://grafeas.io/) – Open artifact metadata API to audit and govern your software supply chain.
* [`Grype`](https://github.com/anchore/grype) – Vulnerability scanner for container images, filesystems, and Software Bills of Materials (SBOMs).
* [`Helm GPG Plugin`](https://github.com/technosophos/helm-gpg) – Chart signing and verification with GnuPG for Helm.
* [`helm-secrets`](https://github.com/jkroepke/helm-secrets) – Helm plugin that helps manage secrets with Git workflow.
* [`in-toto`](https://in-toto.io/) – Framework to secure the integrity of software supply chains.
* [`Notary`](https://github.com/theupdateframework/notary) – Aims to make the internet more secure by making it easy to publish and verify content.
* [`OneFuzz`](https://github.com/microsoft/onefuzz) – Self-hosted Fuzzing-as-a-Service platform.
* [`Open Policy Agent (OPA)`](https://www.openpolicyagent.org/) – Unified toolset and framework for policy across the cloud native stack.
* [`OpenSCAP Base`](https://www.open-scap.org/tools/openscap-base/) – Tool used to evaluate a system against SCAP baseline profiles.
* [`Regula`](https://regula.dev/) – Checks infrastructure as code templates for security and compliance using OPA.
* [`Snyk`](https://snyk.io/) – Finds and fixes vulnerabilities and license violations in open source dependencies.
* [`snync`](https://github.com/snyk-labs/snync) – Prevent and detect dependency confusion supply chain security attacks.
* [`SonarQube`](https://sonarqube.org) – Continuous inspection tool that provides detailed reports during automated testing.
* [`Syft`](https://github.com/anchore/syft) – CLI tool and Go library for generating a Software Bill of Materials (SBOM) from container images and filesystems.
* [`Tang`](https://github.com/latchset/tang) – Server for binding data to network presence.
* [`terrascan`](https://runterrascan.io/) – Static code analyzer for Infrastructure as Code tools.
* [`tfsec`](https://aquasecurity.github.io/tfsec/) – Static analysis security scanner for your Terraform code.
* [`Valgrind`](https://www.valgrind.org/) – Instrumentation framework for building dynamic analysis tools.
* [`Watchtower`](https://containrrr.dev/watchtower/) – Container-based solution for automating Docker container base image updates.

------

## Emails

**[`^        back to top        ^`](#overview)**

* [`10minutemail`](https://10minutemail.com/) – Free Temporary Email.
* [`dkimvalidator`](https://dkimvalidator.com/) – DKIM, SPF, SpamAssassin Email Validator.
* [`mail-tester`](https://www.mail-tester.com/) – Test the Spammyness of your Emails.
* [`spf`](https://mxtoolbox.com/spf.aspx) – SPF Record Check – Lookup SPF Records.
* [`spf-policy-tester`](https://vamsoft.com/support/tools/spf-policy-tester) – SPF Policy Tester.

------

## Endpoint

### Anti-Virus / Anti-Malware

See also *[`Awesome Malware Analysis`](https://github.com/rshipp/awesome-malware-analysis)* – A curated list of awesome malware analysis tools and resources.

**[`^        back to top        ^`](#overview)**

* [`ClamAV`](https://www.clamav.net/) – ClamAV® is an open-source antivirus engine for detecting trojans, viruses, malware & other malicious threats.
* [`Fastfinder`](https://github.com/codeyourweb/fastfinder) – Fast customisable cross-platform suspicious file finder. Supports md5/sha1/sha256 hashs, litteral/wildcard strings, regular expressions and YARA rules. Can easily be packed to be deployed on any windows / linux host.
* [`gocheck`](https://github.com/gatariee/gocheck) – A golang implementation of Matterpreter's [`DefenderCheck`](https://github.com/matterpreter/DefenderCheck) that aims to aid red teams in their malware development capabilities by identifying the exact bytes in their malware that are flagged by security solutions.
* [`Linux Malware Detect`](https://www.rfxn.com/projects/linux-malware-detect/) – A malware scanner for Linux designed around the threats faced in shared hosted environments.
* [`LOKI`](https://github.com/Neo23x0/Loki) – Simple Indicators of Compromise and Incident Response Scanner.
* [`rkhunter`](http://rkhunter.sourceforge.net/) – A Rootkit Hunter for Linux.

### Authentication

See also *[`Awesome WebAuthn`](https://github.com/herrjemand/awesome-webauthn)* – A curated list of awesome WebAuthn resources.

**[`^        back to top        ^`](#overview)**

* [`FreeOTP`](https://freeotp.github.io/) – A two-factor authentication application for systems utilizing one-time password protocols. Tokens can be added easily by scanning a QR code.
* [`Gluu Server`](https://gluu.org/) – Central authentication and authorization for Web and mobile applications.
* [`google-authenticator`](https://github.com/google/google-authenticator) – The Google Authenticator project includes implementations of one-time passcode generators for several mobile platforms, as well as a pluggable authentication module (PAM). One-time passcodes are generated using open standards developed by the Initiative for Open Authentication (OATH) (which is unrelated to OAuth). These implementations support the HMAC-Based One-time Password (HOTP) algorithm specified in RFC 4226 and the Time-based One-time Password (TOTP) algorithm specified in RFC 6238. [Tutorials: How to set up two-factor authentication for SSH login on Linux](http://xmodulo.com/two-factor-authentication-ssh-login-linux.html)
* [`Stegcloak`](https://github.com/kurolabs/stegcloak) – Securely assign Digital Authenticity to any written text.
* [`Teleport`](https://goteleport.com/) – Allows engineers and security professionals to unify access for SSH servers, Kubernetes clusters, web applications, and databases across all environments.

### Configuration Management

**[`^        back to top        ^`](#overview)**

* [`Clevis`](https://github.com/latchset/clevis) – Plugable framework for automated decryption, often used as a Tang client.
* [`Dev-Sec.io`](https://dev-sec.io/) – Server hardening framework providing Ansible, Chef, and Puppet implementations of various baseline security configurations.
* [`Fleet device management`](https://github.com/fleetdm/fleet) – Fleet is the lightweight, programmable telemetry platform for servers and workstations. Get comprehensive, customizable data from all your devices and operating systems.
* [`GLPi`](https://github.com/glpi-project/glpi) – Free Asset and IT Management Software package, Data center management, ITIL Service Desk, licenses tracking and software auditing.
* [`Rudder`](http://www.rudder-project.org/) – Rudder is an easy to use, web-driven, role-based solution for IT Infrastructure Automation & Compliance. Automate common system administration tasks (installation, configuration); Enforce configuration over time (configuring once is good, ensuring that configuration is valid and automatically fixing it is better); Inventory of all managed nodes; Web interface to configure and manage nodes and their configuration; Compliance reporting, by configuration and/or by node.
* [`vps-first-boot`](https://github.com/bigdomainhost/vps-first-boot) – Day-one hardening script for Ubuntu and Debian VPS: creates a sudo user with key login, enables ufw and fail2ban, turns on security updates, and disables root and password SSH only after confirming the new login works.

### Forensics

See also *[`Awesome Forensics`](https://github.com/Cugu/awesome-forensics)* – Free (mostly open source) forensic analysis tools and resources.

**[`^        back to top        ^`](#overview)**

* [`Chainsaw`](https://github.com/WithSecureLabs/chainsaw) – Rapidly search and hunt through Windows forensic artifacts such as Event Logs, MFT, Shimcache, and Amcache using Sigma rules.
* [`grr`](https://github.com/google/grr) – GRR Rapid Response is an incident response framework focused on remote live forensics.
* [`Hayabusa`](https://github.com/Yamato-Security/hayabusa) – Sigma-based threat hunting and fast forensics timeline generator for Windows event logs written in Rust.
* [`ir-rescue`](https://github.com/diogo-fernan/ir-rescue) – *ir-rescue* is a Windows Batch script and a Unix Bash script to comprehensively collect host forensic data during incident response.
* [`LiME`](https://github.com/504ensicsLabs/LiME.git) – Linux Memory Extractor.
* [`Logdissect`](https://github.com/dogoncouch/logdissect) – CLI utility and Python API for analyzing log files and other data.
* [`Maigret`](https://github.com/soxoj/maigret) – Maigret collect a dossier on a person by username only, checking for accounts on a huge number of sites and gathering all the available information from web pages.
* [`Meerkat`](https://github.com/TonyPhipps/Meerkat) – PowerShell-based Windows artifact collection for threat hunting and incident response.
* [`url-sandbox`](https://github.com/qeeqbox/url-sandbox) – Scalable URL Sandbox for analyzing URLs and Domains from phishing attacks.
* [`Velociraptor`](https://github.com/Velocidex/velociraptor) – Advanced digital forensic and incident response (DFIR) tool enhancing visibility across endpoints via VQL queries.
* [`Volatility 3`](https://github.com/volatilityfoundation/volatility3) – Open-source memory forensics framework for extracting digital artifacts from volatile memory (RAM) samples.

### Mobile / Android / iOS

See also *[`android-security-awesome`](https://github.com/ashishb/android-security-awesome)* – A collection of android security related resources. A lot of work is happening in academia and industry on tools to perform dynamic analysis, static analysis and reverse engineering of android apps.

See also *[`Android Exploits`](https://github.com/sundaysec/Android-Exploits)* – Guide on Android Exploitation and Hacks.

**[`^        back to top        ^`](#overview)**

* [`AMExtractor`](https://github.com/ir193/AMExtractor) – AMExtractor can dump out the physical content of your Android device even without kernel source code.
* [`Android Storage Extractor`](https://github.com/51j0/Android-Storage-Extractor) – A tool to extract local data storage of an Android application in one click.
* [`Apktool`](https://github.com/iBotPeaches/Apktool) – A tool for reverse engineering Android apk files.
* [`dotPeek`](https://www.jetbrains.com/decompiler/) – Free-of-charge standalone tool based on ReSharper's bundled decompiler.
* [`enjarify`](https://github.com/Storyyeller/enjarify) – A tool for translating Dalvik bytecode to equivalent Java bytecode.
* [`hardened_malloc`](https://github.com/GrapheneOS/hardened_malloc) – Hardened allocator designed for modern systems. It has integration into Android's Bionic libc and can be used externally with musl and glibc as a dynamic library for use on other Linux-based platforms. It will gain more portability / integration over time.
* [`jadx`](https://github.com/skylot/jadx) – Command line and GUI tools for produce Java source code from Android Dex and Apk files.
* [`Mobile Security Wiki`](https://mobilesecuritywiki.com/) – A collection of mobile security resources.
* [`OSX Security Awesome`](https://github.com/kai5263499/osx-security-awesome) – A collection of OSX and iOS security resources.
* [`OWASP Mobile Security Testing Guide`](https://github.com/OWASP/owasp-mstg) – A comprehensive manual for mobile app security testing and reverse engineering.
* [`Quark-Engine`](https://github.com/quark-engine/quark-engine) – An Obfuscation-Neglect Android Malware Scoring System.
* [`reFlutter`](https://github.com/ptswarm/reFlutter) – Flutter Reverse Engineering Framework.
* [`SecMobi Wiki`](http://wiki.secmobi.com/) – A collection of mobile security resources which including articles, blogs, books, groups, projects, tools and conferences.
* [`symbiote`](https://github.com/hasanfirnas/symbiote) – Your target's phone's front and back cameras can be accessed by sending a link.
* [`Themis`](https://github.com/cossacklabs/themis) – High-level multi-platform cryptographic framework for protecting sensitive data: secure messaging with forward secrecy and secure data storage (AES256GCM), suits for building end-to-end encrypted applications.
* [`UDcide`](https://github.com/UDcide/udcide) – Android Malware Behavior Editor.

### Sandboxing / Isolation

**[`^        back to top        ^`](#overview)**

* [`Bubblewrap`](https://github.com/containers/bubblewrap) – Sandboxing tool for use by unprivileged Linux users.
* [`Dangerzone`](https://dangerzone.rocks/) – Take potentially dangerous PDFs, office documents, or images and convert them to a safe PDF.
* [`Firejail`](https://firejail.wordpress.com/) – SUID program that reduces the risk of security breaches by restricting the running environment.
* [`virtax`](https://github.com/boxd-sh/virtax) – Source-available platform that runs untrusted workloads in KVM microVMs, with isolated networks and per-machine egress rules.

------

## Exfiltration Tools

**[`^        back to top        ^`](#overview)**

* [`DET`](https://github.com/sensepost/DET) – Proof of concept to perform data exfiltration using either single or multiple channel(s) at the same time.
* [`dnscat2`](https://github.com/iagox86/dnscat2) – Tool designed to create an encrypted command and control channel over the DNS protocol, which is an effective tunnel out of almost every network.
* [`Iodine`](https://code.kryo.se/iodine/) – Tunnel IPv4 data through a DNS server; useful for exfiltration from networks where Internet access is firewalled, but DNS queries are allowed.
* [`pwnat`](https://github.com/samyk/pwnat) – Punches holes in firewalls and NATs.
* [`QueenSono`](https://github.com/ariary/QueenSono) – Client/Server Binaries for data exfiltration with ICMP. Useful in a network where ICMP protocol is less monitored than others (which is a common case).
* [`tgcd`](http://tgcd.sourceforge.net/) – Simple Unix network utility to extend the accessibility of TCP/IP based network services beyond firewalls.
* [`TrevorC2`](https://github.com/trustedsec/trevorc2) – Client/server tool for masking command and control and data exfiltration through a normally browsable website, not typical HTTP POST requests.

------

## Exploit Development Tools

See also *[`Reverse Engineering`](#reverse-engineering)*.

**[`^        back to top        ^`](#overview)**

* [`Magic Unicorn`](https://github.com/trustedsec/unicorn) – Shellcode generator for numerous attack vectors, including Microsoft Office macros, PowerShell, HTML applications (HTA), or `certutil` (using fake certificates).
* [`peda`](https://github.com/longld/peda) – Python Exploit Development Assistance for GDB.
* [`Pwntools`](https://github.com/Gallopsled/pwntools) – Rapid exploit development framework built for use in CTFs.
* [`VcenterKit`](https://github.com/W01fh4cker/VcenterKit) – Vcenter Comprehensive Penetration and Exploitation Toolkit.
* [`Wordpress Exploit Framework`](https://github.com/rastating/wordpress-exploit-framework) – Ruby framework for developing and using modules which aid in the penetration testing of WordPress powered websites and systems.

------

## Hash Cracking Tools

See also *[`Awesome Password Cracking`](https://github.com/shogo82148/awesome-password-cracking)* – A curated list of tools, research, and papers related to password cracking.

**[`^        back to top        ^`](#overview)**

* [`BruteForce Wallet`](https://github.com/glv2/bruteforce-wallet) – Find the password of an encrypted wallet file (i.e. `wallet.dat`).
* [`CeWL`](https://digi.ninja/projects/cewl.php) – Generates custom wordlists by spidering a target's website and collecting unique words.
* [`crackstation`](https://crackstation.net/) – Password Hash Cracker.
* [`duplicut`](https://github.com/nil0x42/duplicut) – Quickly remove duplicates, without changing the order, and without getting OOM on huge wordlists.
* [`GoCrack`](https://github.com/fireeye/gocrack) – Management Web frontend for distributed password cracking sessions using hashcat (or other supported tools) written in Go.
* [`Hashcat`](https://hashcat.net/hashcat/) – The more fast hash cracker.
* [`hate_crack`](https://github.com/trustedsec/hate_crack) – Tool for automating cracking methodologies through Hashcat.
* [`John the Ripper`](http://www.openwall.com/john/) – Fast password cracker.
* [`JWT Cracker`](https://github.com/lmammino/jwt-cracker) – Simple HS256 JSON Web Token (JWT) token brute force cracker.
* [`pydictor`](https://github.com/LandGrey/pydictor) – A powerful and useful hacker dictionary builder for a brute-force attack.
* [`Rar Crack`](http://rarcrack.sourceforge.net) – RAR bruteforce cracker.

------

## Hex Editors

**[`^        back to top        ^`](#overview)**

* [`Bless`](https://github.com/bwrsandman/Bless) – High quality, full featured, cross-platform graphical hex editor written in Gtk#.
* [`Frhed`](http://frhed.sourceforge.net/) – Binary file editor for Windows.
* [`Hex Fiend`](http://ridiculousfish.com/hexfiend/) – Fast, open source, hex editor for macOS with support for viewing binary diffs.
* [`hexedit`](https://github.com/pixel/hexedit) – Simple, fast, console-based hex editor.
* [`HexEdit.js`](https://hexed.it) – Browser-based hex editing.
* [`Hexinator`](https://hexinator.com/) – World's finest (proprietary, commercial) Hex Editor.
* [`ImHex`](https://github.com/WerWolv/ImHex) – Feature-rich hex editor for reverse engineers and programmers with a custom pattern language, data inspector, and disassembler.
* [`wxHexEditor`](http://www.wxhexeditor.org/) – Free GUI hex editor for GNU/Linux, macOS, and Windows.

------

## Incident Response

**[`^        back to top        ^`](#overview)**

* [`AutoMacTC`](https://github.com/CrowdStrike/automactc) – Modular, automated forensic triage collection framework for macOS.
* [`aws_ir`](https://github.com/ThreatResponse/aws_ir) – Automates your incident response with zero security preparedness assumptions.
* [`CIRTKit`](https://github.com/opensourcesec/CIRTKit) – Scriptable Digital Forensics and Incident Response toolkit built on Viper.
* [`LogonTracer`](https://github.com/JPCERTCC/LogonTracer) – Investigate malicious Windows logon by visualizing and analyzing Windows event log.
* [`Margarita Shotgun`](https://github.com/ThreatResponse/margaritashotgun) – Command line utility to parallelize remote memory acquisition.
* [`OSXAuditor`](https://github.com/jipegit/OSXAuditor) – Free macOS computer forensics tool.
* [`OSXCollector`](https://github.com/Yelp/osxcollector) – Forensic evidence collection & analysis toolkit for macOS.
* [`RedEye`](https://cisagov.github.io/RedEye/) – Analytic tool to assist teams with visualizing and reporting C2 activities and attack paths.
* [`TheHive`](https://thehive-project.org/) – Scalable, free Security Incident Response Platform.
* [`threat_note`](https://github.com/defpoint/threat_note) – Web application to allow security researchers the ability to add and retrieve indicators.
* [`Untitled Goose Tool`](https://github.com/cisagov/untitledgoosetool) – Assists IR teams by exporting cloud artifacts from Azure/M365 environments.

------

## Intentionally Vulnerable Systems

**[`^        back to top        ^`](#overview)**

* [`Damn Vulnerable Web Application (DVWA)`](https://hub.docker.com/r/citizenstig/dvwa/) – `docker pull citizenstig/dvwa`.
* [`OWASP Juice Shop`](https://github.com/bkimminich/juice-shop#docker-container--) – `docker pull bkimminich/juice-shop`.
* [`OWASP Mutillidae II Web Pen-Test Practice Application`](https://hub.docker.com/r/citizenstig/nowasp/) – `docker pull citizenstig/nowasp`.
* [`OWASP NodeGoat`](https://github.com/owasp/nodegoat#option-3---run-nodegoat-on-docker) – `docker-compose build && docker-compose up`.
* [`OWASP Security Shepherd`](https://hub.docker.com/r/ismisepaul/securityshepherd/) – `docker pull ismisepaul/securityshepherd`.
* [`OWASP WebGoat`](https://github.com/WebGoat/WebGoat) – Deliberately insecure web application maintained by OWASP to teach web security lessons (`docker pull webgoat/webgoat`).
* [`Vulnerability as a service: Heartbleed`](https://hub.docker.com/r/hmlio/vaas-cve-2014-0160/) – `docker pull hmlio/vaas-cve-2014-0160`.
* [`Vulnerability as a service: SambaCry`](https://hub.docker.com/r/vulnerables/cve-2017-7494/) – `docker pull vulnerables/cve-2017-7494`.
* [`Vulnerability as a service: Shellshock`](https://hub.docker.com/r/hmlio/vaas-cve-2014-6271/) – `docker pull hmlio/vaas-cve-2014-6271`.
* [`Vulnerable WordPress Installation`](https://hub.docker.com/r/wpscanteam/vulnerablewordpress/) – `docker pull wpscanteam/vulnerablewordpress`.

------

## Multi-paradigm Frameworks

**[`^        back to top        ^`](#overview)**

* [`Armitage`](http://fastandeasyhacking.com/) – Java-based GUI front-end for the Metasploit Framework.
* [`AutoSploit`](https://github.com/NullArray/AutoSploit) – Automated mass exploiter, which collects target by employing the Shodan API and programmatically chooses Metasploit exploit modules based on the Shodan query.
* [`Decker`](https://github.com/stevenaldinger/decker) – Penetration testing orchestration and automation framework, which allows writing declarative, reusable configurations capable of ingesting variables and using outputs of tools it has run as inputs to others.
* [`Faraday`](https://github.com/infobyte/faraday) – Multiuser integrated pentesting environment for red teams performing cooperative penetration tests, security audits, and risk assessments.
* [`Metasploit Framework`](https://github.com/rapid7/metasploit-framework) – A tool for developing and executing exploit code against a remote target machine. Other important sub-projects include the Opcode Database, shellcode archive and related research.
* [`Pupy`](https://github.com/n1nj4sec/pupy) – Cross-platform (Windows, Linux, macOS, Android) remote administration and post-exploitation tool.
* [`Shuffle`](https://shuffler.io/) – Graphical generalized workflow (automation) builder for IT professionals and blue teamers (SOAR).

------

## Network

**[`^        back to top        ^`](#overview)**

* [`Chisel`](https://github.com/jpillora/chisel) – Fast TCP/UDP tunnel transported over HTTP and secured via SSH, widely used for network pivoting through firewalls.
* [`CUBE Config Health Check`](https://iptbuzz.github.io/cube-config-health-check/) – Browser page that checks a Cisco CUBE (session border controller) running config for toll fraud gaps, TLS mistakes and known bugs. The config stays in the browser.
* [`dnstwist`](https://github.com/elceef/dnstwist) – Domain name permutation engine for detecting typo squatting, phishing and corporate espionage.
* [`dsniff`](https://www.monkey.org/~dugsong/dsniff/) – Collection of tools for network auditing and pentesting.
* [`IKEForce`](https://github.com/SpiderLabs/ikeforce) – Command line IPSEC VPN brute forcing tool for Linux that allows group name/ID enumeration and XAUTH brute forcing capabilities.
* [`Impacket`](https://github.com/fortra/impacket) – Collection of Python classes for working with low-level network protocols (SMB, MSRPC, Kerberos, LDAP, NTLM).
* [`Intercepter-NG`](http://sniff.su/) – Multifunctional network toolkit.
* [`Legion`](https://github.com/GoVanguard/legion) – Graphical semi-automated discovery and reconnaissance framework based on Python 3 and forked from SPARTA.
* [`Ligolo-ng`](https://github.com/nicocha30/ligolo-ng) – Lightweight, fast tunneling and pivoting tool for pentesters that routes traffic through a virtual TUN interface instead of SOCKS.
* [`Ncrack`](https://nmap.org/ncrack/) – High-speed network authentication cracking tool built to help companies secure their networks by proactively testing all their hosts and networking devices for poor passwords.
* [`NetExec`](https://github.com/Pennyw0rth/NetExec) – A network service exploitation tool that helps automate assessing the security of large networks.
* [`network-segmentation-cheat-sheet`](https://github.com/sergiomarotco/Network-segmentation-cheat-sheet) – This project was created to publish the best practices for segmentation of the corporate network of any company. In general, the schemes in this project are suitable for any company.
* [`Network-Tools.com`](http://network-tools.com/) – Website offering an interface to numerous basic network utilities like `ping`, `traceroute`, `whois`, and more.
* [`pivotsuite`](https://github.com/RedTeamOperations/PivotSuite) – Portable, platform independent and powerful network pivoting toolkit.
* [`Praeda`](http://h.foofus.net/?page_id=218) – Automated multi-function printer data harvester for gathering usable data during security assessments.
* [`Printer Exploitation Toolkit (PRET)`](https://github.com/RUB-NDS/PRET) – Tool for printer security testing capable of IP and USB connectivity, fuzzing, and exploitation of PostScript, PJL, and PCL printer language features.
* [`routersploit`](https://github.com/reverse-shell/routersploit) – Open source exploitation framework similar to Metasploit but dedicated to embedded devices.
* [`rshijack`](https://github.com/kpcyrd/rshijack) – TCP connection hijacker, Rust rewrite of `shijack`.
* [`SigPloit`](https://github.com/SigPloiter/SigPloit) – Signaling security testing framework dedicated to telecom security for researching vulnerabilites in the signaling protocols used in mobile (cellular phone) operators.
* [`Smart Install Exploitation Tool (SIET)`](https://github.com/Sab0tag3d/SIET) – Scripts for identifying Cisco Smart Install-enabled switches on a network and then manipulating them.
* [`SPARTA`](https://sparta.secforce.com/) – Graphical interface offering scriptable, configurable access to existing network infrastructure scanning and enumeration tools.
* [`THC Hydra`](https://github.com/vanhauser-thc/thc-hydra) – Online password cracking tool with built-in support for many network protocols, including HTTP, SMB, FTP, telnet, ICQ, MySQL, LDAP, IMAP, VNC, and more.
* [`Tsunami`](https://github.com/google/tsunami-security-scanner) – General purpose network security scanner with an extensible plugin system for detecting high severity vulnerabilities with high confidence.
* [`Zarp`](https://github.com/hatRiot/zarp) – Network attack tool centered around the exploitation of local networks.

### Anti-Spam

**[`^        back to top        ^`](#overview)**

* [`rspamd`](https://github.com/rspamd/rspamd) – Fast, free and open-source spam filtering system.
* [`Spam Scanner`](https://github.com/spamscanner) – Anti-Spam Scanning Service and Anti-Spam API.
* [`SpamAssassin`](https://spamassassin.apache.org/) – A powerful and popular email spam filter employing a variety of detection technique.

### DDoS Tools

**[`^        back to top        ^`](#overview)**

* [`Anevicon`](https://github.com/rozgo/anevicon) – Powerful UDP-based load generator, written in Rust.
* [`D(HE)ater`](https://github.com/Balasys/dheater) – D(HE)ater sends forged cryptographic handshake messages to enforce the Diffie-Hellman key exchange.
* [`DDoS-Ripper`](https://github.com/palahsu/DDoS-Ripper) – Distributable Denied-of-Service (DDOS) attack server that cuts off targets or surrounding infrastructure in a flood of Internet traffic.
* [`Ddosify`](https://github.com/ddosify/ddosify) – Effortless Kubernetes Monitoring and Performance Testing. Available on CLI, Self-Hosted, and Cloud.
* [`Finshir`](https://github.com/isgasho/finshir) – A coroutines-driven Low & Slow traffic generator, written in Rust.
* [`HOIC`](https://sourceforge.net/projects/high-orbit-ion-cannon/) – Updated version of Low Orbit Ion Cannon, has 'boosters' to get around common counter measures.
* [`Impulse`](https://github.com/LimerBoy/Impulse) – Modern Denial-of-service ToolKit.
* [`Low Orbit Ion Canon (LOIC)`](https://github.com/NewEraCracker/LOIC) – Open source network stress tool written for Windows.
* [`Memcrashed`](https://github.com/649/Memcrashed-DDoS-Exploit) – DDoS attack tool for sending forged UDP packets to vulnerable Memcached servers obtained using Shodan API.
* [`SlowLoris`](https://github.com/gkbrk/slowloris) – DoS tool that uses low bandwidth on the attacking side.
* [`T50`](https://gitlab.com/fredericopissarra/t50/) – Faster network stress tool.
* [`UFONet`](https://github.com/epsylon/ufonet) – Abuses OSI layer 7 HTTP to create/manage 'zombies' and to conduct different attacks using; `GET`/`POST`, multithreading, proxies, origin spoofing methods, cache evasion techniques, etc.

### Firewall

**[`^        back to top        ^`](#overview)**

* [`blocklist-ipsets`](https://github.com/firehol/blocklist-ipsets) – ipsets dynamically updated with firehol's update-ipsets.sh script.
* [`fwknop`](https://www.cipherdyne.org/fwknop/) – Protects ports via Single Packet Authorization in your firewall.
* [`Gatekeeper`](https://github.com/AltraMayor/gatekeeper) – First open source Distributed Denial of Service (DDoS) protection system.
* [`IPFire`](https://www.ipfire.org/) – Hardened GNU/Linux based router and firewall distribution.
* [`ipset`](https://ipset.netfilter.org/) – Framework inside the Linux kernel, which can be administered by the ipset utility. Depending on the type, an IP set may store IP addresses, networks, (TCP/UDP) port numbers, MAC addresses, interface names or combinations of them in a way, which ensures lightning speed when matching an entry against a set.
* [`Net Labs`](https://protagonistlabs.app/netlabs/) – Per-program network monitor and firewall for Windows and Linux that stops unknown programs before their first packet and prompts for a rule (paid, 14-day free trial).
* [`OPNsense`](https://opnsense.org/) – is an open source, easy-to-use and easy-to-build FreeBSD based firewall and routing platform. OPNsense includes most of the features available in expensive commercial firewalls, and more in many cases. It brings the rich feature set of commercial offerings with the benefits of open and verifiable sources.
* [`pfSense`](https://www.pfsense.org/) – Firewall and Router FreeBSD distribution.

### Honey Pot / Honey Net

See also *[`awesome-honeypots`](https://github.com/paralax/awesome-honeypots)* – The canonical awesome honeypot list.

**[`^        back to top        ^`](#overview)**

* [`Amun`](https://github.com/zeroq/amun) – Amun Python-based low-interaction Honeypot.
* [`Artillery`](https://github.com/kraloveckey/artillery) – An advanced active deception framework, high-interaction honeypot suite and open-source blue team tool designed to protect operating systems or networks through multiple methods.
* [`CanaryTokens`](https://github.com/thinkst/canarytokens) – Self-hostable honeytoken generator and reporting dashboard.
* [`Conpot`](http://conpot.org/) – ICS/SCADA Honeypot. Conpot is a low interactive server side Industrial Control Systems honeypot designed to be easy to deploy, modify and extend. By providing a range of common industrial control protocols we created the basics to build your own system, capable to emulate complex infrastructures to convince an adversary that he just found a huge industrial complex. To improve the deceptive capabilities, we also provided the possibility to server a custom human machine interface to increase the honeypots attack surface. The response times of the services can be artificially delayed to mimic the behaviour of a system under constant load. Because we are providing complete stacks of the protocols, Conpot can be accessed with productive HMI's or extended with real hardware. Conpot is developed under the umbrella of the Honeynet Project and on the shoulders of a couple of very big giants.
* [`Cuckoo Sandbox`](http://www.cuckoosandbox.org/) – Cuckoo Sandbox is an Open Source software for automating analysis of suspicious files. To do so it makes use of custom components that monitor the behavior of the malicious processes while running in an isolated environment.
* [`Endlessh`](https://github.com/skeeto/endlessh) – SSH tarpit that slowly sends an endless banner.
* [`Glastopf`](http://glastopf.org/) – Glastopf is a Honeypot which emulates thousands of vulnerabilities to gather data from attacks targeting web applications. The principle behind it is very simple: Reply the correct response to the attacker exploiting the web application.
* [`HoneyPy`](https://github.com/foospidy/HoneyPy) – HoneyPy is a low to medium interaction honeypot. It is intended to be easy to: deploy, extend functionality with plugins, and apply custom configurations.
* [`HonSSH`](https://github.com/tnich/honssh) – HonSSH is a high-interaction Honey Pot solution. HonSSH will sit between an attacker and a honey pot, creating two separate SSH connections between them.
* [`Kippo`](https://github.com/desaster/kippo) – Kippo is a medium interaction SSH honeypot designed to log brute force attacks and, most importantly, the entire shell interaction performed by the attacker.
* [`Kojoney`](http://kojoney.sourceforge.net/) – Kojoney is a low level interaction honeypot that emulates an SSH server. The daemon is written in Python using the Twisted Conch libraries.
* [`Kushtaka`](https://kushtaka.org) – Sustainable all-in-one honeypot and honeytoken orchestrator.
* [`LaBrea`](http://labrea.sourceforge.net/labrea-info.html) – Program that answers ARP requests for unused IP space (tarpit).
* [`Manuka`](https://github.com/spaceraccoon/manuka) – OSINT honeypot that monitors reconnaissance attempts by threat actors.

### IDS / IPS / Host IDS / Host IPS

See also *[`Awesome Suricata`](https://github.com/satta/awesome-suricata)* – A curated list of awesome things related to Suricata.

**[`^        back to top        ^`](#overview)**

* [`AIEngine`](https://bitbucket.org/camp0/aiengine) – AIEngine is a next generation interactive/programmable Python/Ruby/Java/Lua packet inspection engine with capabilities of learning without any human intervention, NIDS(Network Intrusion Detection System) functionality, DNS domain classification, network collector, network forensics and many others.
* [`CrowdSec`](https://github.com/crowdsecurity/crowdsec) – CrowdSec is a free, modern & collaborative behavior detection engine, coupled with a global IP reputation network. It stacks on Fail2Ban's philosophy but is IPV6 compatible and 60x faster (Go vs Python), uses Grok patterns to parse logs and YAML scenario to identify behaviors. CrowdSec is engineered for modern Cloud / Containers / VM based infrastructures (by decoupling detection and remediation). Once detected, you can remedy threats with various bouncers (firewall block, nginx http 403, Captchas, etc.) while the aggressive IPs can be sent to CrowdSec for curation before being shared among all users to further strengthen the community.
* [`Denyhosts`](http://denyhosts.sourceforge.net/) – Thwart SSH dictionary based attacks and brute force attacks.
* [`Fail2Ban`](https://github.com/fail2ban/fail2ban) – Scans log files and takes action on IPs that show malicious behavior.
* [`maltrail`](https://github.com/stamparm/maltrail) – Malicious traffic detection system.
* [`OSSEC`](https://ossec.github.io/) – Comprehensive Open Source HIDS. Not for the faint of heart. Takes a bit to get your head around how it works. Performs log analysis, file integrity checking, policy monitoring, rootkit detection, real-time alerting and active response. It runs on most operating systems, including Linux, MacOS, Solaris, HP-UX, AIX and Windows. Plenty of reasonable documentation. Sweet spot is medium to large deployments.
* [`Security Onion`](https://securityonionsolutions.com/) – Security Onion is a Linux distro for intrusion detection, network security monitoring, and log management. It's based on Ubuntu and contains Snort, Suricata, Zeek, OSSEC, Sguil, Squert, Snorby, ELSA, Xplico, NetworkMiner, and many other security tools. The easy-to-use Setup wizard allows you to build an army of distributed sensors for your enterprise in minutes!
* [`Snort`](https://www.snort.org/) – Snort is a free and open source network intrusion prevention system (NIPS) and network intrusion detection system (NIDS)created by Martin Roesch in 1998. Snort is now developed by Sourcefire, of which Roesch is the founder and CTO. In 2009, Snort entered InfoWorld's Open Source Hall of Fame as one of the "greatest [pieces of] open source software of all time".
* [`ssh-audit`](https://github.com/jtesta/ssh-audit) – SSH server & client auditing (banner, key exchange, encryption, mac, compression, compatibility, security, etc).
* [`SSHGuard`](http://www.sshguard.net/) – A software to protect services in addition to SSH, written in C.
* [`sshwatch`](https://github.com/marshyski/sshwatch) – IPS for SSH similar to DenyHosts written in Python. It also can gather information about attacker during the attack in a log.
* [`Stealth`](https://fbb-git.gitlab.io/stealth/) – File integrity checker that leaves virtually no sediment. Controller runs from another machine, which makes it hard for an attacker to know that the file system is being checked at defined pseudo random intervals over SSH. Highly recommended for small to medium deployments.
* [`Suricata`](https://suricata.io/) – Suricata is a high performance Network IDS, IPS and Network Security Monitoring engine. Open Source and owned by a community run non-profit foundation, the Open Information Security Foundation (OISF). Suricata is developed by the OISF and its supporting vendors.
* [`wazuh`](https://github.com/wazuh/wazuh) – Wazuh is a free and open source XDR platform used for threat prevention, detection, and response. It is capable of protecting workloads across on-premises, virtualized, containerized, and cloud-based environments. Great tool foor all kind of deployments, it includes SIEM capabitilies (indexing + searching + WUI).
* [`Wazuh-Rules`](https://github.com/socfortress/Wazuh-Rules) – Advanced Wazuh Rules for more accurate threat detection. Feel free to implement within your own Wazuh environment, contribute, or fork.
* [`Zeek`](https://zeek.org/) – Zeek is a powerful network analysis framework that is much different from the typical IDS you may know.
* [`zeek2es`](https://github.com/corelight/zeek2es) – An open source tool to convert Zeek logs to Elastic/OpenSearch. You can also output pure JSON from Zeek's TSV logs!

### IP

**[`^        back to top        ^`](#overview)**

* [`abuseipdb`](https://www.abuseipdb.com/) – Check an IP Address, Domain Name, or Subnet.
* [`CIDR Calculator`](https://jhooq.com/tools/cidr-calculator/) – IPv4 and IPv6 CIDR calculator in the browser: usable hosts with AWS, Azure and Google Cloud reserved addresses, IP range to CIDR, overlap check, merge and VLSM split.
* [`CloakQuest3r`](https://github.com/spyboy-productions/CloakQuest3r) – Uncover the true IP address of websites safeguarded by Cloudflare & Others.
* [`cyberbro`](https://github.com/stanfrbd/cyberbro) – A simple application that extracts your IoCs from garbage input and checks their reputation using multiple CTI services.
* [`ifconfig.io`](https://ifconfig.io/) – What is my ip address?.
* [`iknowwhatyoudownload`](https://iknowwhatyoudownload.com/en/peer/) – Use internet connection of other people (Wi Fi, their computers, tablets and smartphones) to know what they download in torrent network.
* [`ipdeny`](https://www.ipdeny.com/ipblocks/) – All country IP block files are provided in CIDR format.
* [`myip`](https://myip.ms/) – Live Whois IP Source.
* [`subnet-calculator`](https://www.subnet-calculator.com/cidr.php) – The CIDR Calculator enables CIDR network calculations using IP address, subnet mask, mask bits, maximum required IP addresses and maximum required subnets.

### Monitoring / Logging / Event Management

**[`^        back to top        ^`](#overview)**

* [`Arkime`](https://github.com/arkime/arkime) – Augments your current security infrastructure to store and index network traffic in PCAP format.
* [`BoxyHQ`](https://github.com/retracedhq/retraced) – Open source API for security and compliance audit logging.
* [`certificate-expiry-monitor`](https://github.com/muxinc/certificate-expiry-monitor) – Utility that exposes the expiry of TLS certificates as Prometheus metrics.
* [`ChopShop`](https://github.com/MITRECND/chopshop) – Framework to aid analysts in the creation and execution of decoders and detectors of APT tradecraft.
* [`Crossfeed`](https://docs.crossfeed.cyber.dhs.gov/) – Continuously enumerates and monitors an organization's public-facing attack surface.
* [`Event Labs`](https://protagonistlabs.app/eventlabs/) – Windows Event Log browser whose RDP attack report lists every address that tried to log on, its failed logons, targeted accounts, and login verdict (paid, 14-day free trial).
* [`FIR`](https://github.com/certsocietegenerale/FIR) – Fast Incident Response, a cybersecurity incident management platform.
* [`ftagent-lite`](https://github.com/Flowtriq/ftagent-lite) – Lightweight open-source DDoS traffic monitor for Linux. Per-packet inspection detects attack types in real time, with PCAP capture and alerting.
* [`httpry`](http://dumpsterventures.com/jason/httpry/) – httpry is a specialized packet sniffer designed for displaying and logging HTTP traffic. It is not intended to perform analysis itself, but to capture, parse, and log the traffic for later analysis. It can be run in real-time displaying the traffic as it is parsed, or as a daemon process that logs to an output file. It is written to be as lightweight and flexible as possible, so that it can be easily adaptable to different applications.
* [`httpx`](https://github.com/projectdiscovery/httpx) – Fast and multi-purpose HTTP toolkit that allows running multiple probes using the retryablehttp library. It is designed to maintain result reliability with an increased number of threads.
* [`Icinga`](https://icinga.com/) – Modular redesign of Nagios with pluggable user interfaces.
* [`IsDownNow`](https://isdownnow.com/) – Instant web utility to check whether a website or major service is down, with live outage tracking, HTTP status checks, DNS lookup, and SSL certificate inspection.
* [`justniffer`](http://justniffer.sourceforge.net/) – Justniffer is a network protocol analyzer that captures network traffic and produces logs in a customized way, can emulate Apache web server log files, track response times and extract all "intercepted" files from the HTTP traffic.
* [`Locust`](https://locust.io/) – Open source load testing tool in which you can define user behaviour with Python code.
* [`LogESP`](https://github.com/dogoncouch/LogESP) – Open Source SIEM (Security Information and Event Management system).
* [`Matano`](https://github.com/matanolabs/matano) – Open source serverless security lake platform on AWS that lets you ingest, store, and analyze petabytes of security data into an Apache Iceberg data lake and run realtime Python detections as code.
* [`Nagios`](https://nagios.org) – Popular network and service monitoring solution and reporting platform.
* [`netronome`](https://github.com/autobrr/netronome) – A modern network speed testing and monitoring tool built with Go and React. A complete network performance monitoring solution with distributed agents, real-time metrics, and beautiful visualizations.
* [`ngrep`](http://ngrep.sourceforge.net/) – ngrep strives to provide most of GNU grep's common features, applying them to the network layer. ngrep is a pcap-aware tool that will allow you to specify extended regular or hexadecimal expressions to match against data payloads of packets. It currently recognizes IPv4/6, TCP, UDP, ICMPv4/6, IGMP and Raw across Ethernet, PPP, SLIP, FDDI, Token Ring and null interfaces, and understands BPF filter logic in the same fashion as more common packet sniffing tools, such as tcpdump and snoop.
* [`NoCert`](https://nocert.io/) – Discovers public and internal TLS certificates and alerts before they expire. Free plan for professional use with 50 active certificates.
* [`ntopng`](http://www.ntop.org/products/traffic-analysis/ntop/) – Ntopng is a network traffic probe that shows the network usage, similar to what the popular top Unix command does.
* [`OpenNMS`](https://opennms.org/) – Free and feature-rich networking monitoring system.
* [`opensnitch`](https://github.com/evilsocket/opensnitch) – OpenSnitch is a GNU/Linux port of the Little Snitch application firewall.
* [`openvpn-monitor`](https://github.com/furlongm/openvpn-monitor) – Web based OpenVPN monitor, that shows current connection information, such as users, location and data transferred.
* [`osquery`](https://github.com/facebook/osquery) – Operating system instrumentation framework exposing the OS as a high-performance relational database.
* [`OSSIM`](https://www.alienvault.com/open-threat-exchange/projects) – OSSIM provides all of the features that a security professional needs from a SIEM offering – event collection, normalization, and correlation.
* [`OwlH`](https://www.owlh.net/) – Helps manage network IDS at scale by visualizing Suricata, Zeek, and Moloch life cycles.
* [`plow`](https://github.com/six-ddc/plow) – High-performance HTTP benchmarking tool with real-time web UI and terminal displaying.
* [`Prelude`](https://www.prelude-siem.org/) – Prelude is a Universal "Security Information & Event Management" (SIEM) system. Prelude collects, normalizes, sorts, aggregates, correlates and reports all security-related events independently of the product brand or license giving rise to such events; Prelude is "agentless".
* [`Respounder`](https://github.com/codeexpress/respounder) – Detects the presence of the Responder LLMNR/NBT-NS/MDNS poisoner on a network.
* [`RITA (Real Intelligence Threat Analysis)`](https://github.com/activecm/rita) – Open source framework for network traffic analysis that ingests Zeek logs.
* [`sagan`](http://sagan.quadrantsec.com/) – Sagan uses a 'Snort like' engine and rules to analyze logs (syslog/event log/snmptrap/netflow/etc).
* [`SpoofSpotter`](https://github.com/NetSPI/SpoofSpotter) – Catch spoofed NetBIOS Name Service (NBNS) responses.
* [`Starbase`](https://github.com/JupiterOne/starbase) – Collects assets and relationships from services and systems into an intuitive graph view.
* [`uptime-kuma`](https://github.com/louislam/uptime-kuma) – Fancy self-hosted monitoring tool.
* [`VAST`](https://github.com/tenzir/vast) – Open source security data pipeline engine for structured event data, supporting high-volume telemetry ingestion, compaction, and retrieval; purpose-built for security content execution, guided threat hunting, and large-scale investigation.
* [`Zabbix`](https://www.zabbix.com/) – Mature, enterprise-level platform to monitor large-scale IT environments.

### Network Reconnaissance Tools

**[`^        back to top        ^`](#overview)**

* [`ACLight`](https://github.com/cyberark/ACLight) – Script for advanced discovery of sensitive Privileged Accounts – includes Shadow Admins.
* [`AQUATONE`](https://github.com/michenriksen/aquatone) – Subdomain discovery tool utilizing various open sources producing a report that can be used as input to other tools.
* [`censys-python`](https://github.com/censys/censys-python) – Python wrapper to the Censys REST API.
* [`CloudFail`](https://github.com/m0rtem/CloudFail) – Unmask server IP addresses hidden behind Cloudflare by searching old database records and detecting misconfigured DNS.
* [`dnschecker`](https://dnschecker.org/) – Online DNS Check.
* [`DNSDumpster`](https://dnsdumpster.com/) – Online DNS recon and search service.
* [`dnsenum`](https://github.com/fwaeytens/dnsenum/) – Perl script that enumerates DNS information from a domain, attempts zone transfers, performs a brute force dictionary style attack, and then performs reverse look-ups on the results.
* [`dnsmap`](https://github.com/makefu/dnsmap/) – Passive DNS network mapper.
* [`dnsrecon`](https://github.com/darkoperator/dnsrecon/) – DNS enumeration script.
* [`dnstracer`](http://www.mavetju.org/unix/dnstracer.php) – Determines where a given DNS server gets its information from, and follows the chain of DNS servers.
* [`fierce`](https://github.com/mschwager/fierce) – Python3 port of the original `fierce.pl` DNS reconnaissance tool for locating non-contiguous IP space.
* [`graphpath`](https://github.com/ocochard/graphpath) – Graphpath generates an ASCII network diagram from the route table of a Unix/Linux.
* [`MAC Address Vendor Lookup`](https://mac-address.alldatafeeds.com/mac-address-lookup) – By a given MAC address/OUI/IAB, retrieve OUI vendor information, detect virtual machines, manufacturer, locations, read the information encoded in the MAC, and get our research's results regarding any MAC address, OUI, IAB, IEEE.
* [`Mass Scan`](https://github.com/robertdavidgraham/masscan) – TCP port scanner, spews SYN packets asynchronously, scanning entire Internet in under 5 minutes.
* [`netdiscover`](https://github.com/netdiscover-scanner/netdiscover) – Network address discovery scanner, based on ARP sweeps, developed mainly for those wireless networks without a DHCP server.
* [`nmap`](https://nmap.org/) – Free security scanner for network exploration & security audits.
* [`OWASP Amass`](https://github.com/OWASP/Amass) – Subdomain enumeration via scraping, web archives, brute forcing, permutations, reverse DNS sweeping, TLS certificates, passive DNS data sources, etc.
* [`passivedns`](https://github.com/gamelinux/passivedns) – Network sniffer that logs all DNS server replies for use in a passive DNS setup.
* [`passivedns-client`](https://github.com/chrislee35/passivedns-client) – Library and query tool for querying several passive DNS providers.
* [`RustScan`](https://github.com/rustscan/rustscan) – Lightweight and quick open-source port scanner designed to automatically pipe open ports into Nmap.
* [`ScanCannon`](https://github.com/johnnyxmas/ScanCannon) – POSIX-compliant BASH script to quickly enumerate large networks by calling `masscan` to quickly identify open ports and then `nmap` to gain details on the systems/services on those ports.
* [`scanless`](https://github.com/vesche/scanless) – Utility for using websites to perform port scans on your behalf so as not to reveal your own IP.
* [`WatchYourLAN`](https://github.com/aceberg/WatchYourLAN) – Lightweight network IP scanner. Can be used to notify about new hosts and monitor host online/offline history.
* [`XRay`](https://github.com/evilsocket/xray) – Network (sub)domain discovery and reconnaissance automation tool.
* [`zmap`](https://zmap.io/) – Open source network scanner that enables researchers to easily perform Internet-wide network studies.

### Network Traffic Replay and Editing Tools

**[`^        back to top        ^`](#overview)**

* [`bittwist`](http://bittwist.sourceforge.net/) – Simple yet powerful libpcap-based Ethernet packet generator useful in simulating networking traffic or scenario, testing firewall, IDS, and IPS, and troubleshooting various network problems.
* [`hping3`](https://github.com/antirez/hping) – Network tool able to send custom TCP/IP packets.
* [`libcrafter`](https://github.com/pellegre/libcrafter) – High level C++ network packet sniffing and crafting library.
* [`pig`](https://github.com/rafael-santiago/pig) – GNU/Linux packet crafting tool.
* [`scapy`](https://github.com/secdev/scapy) – Python-based interactive packet manipulation program and library.
* [`tcpreplay`](https://tcpreplay.appneta.com/) – Suite of free Open Source utilities for editing and replaying previously captured network traffic.
* [`TraceWrangler`](https://www.tracewrangler.com/) – Network capture file toolkit that can edit and merge `pcap` or `pcapng` files with batch editing features.
* [`WireEdit`](https://wireedit.com/) – Full stack WYSIWYG pcap editor (requires a free license to edit packets).

### Network Vulnerability Scanners

**[`^        back to top        ^`](#overview)**

* [`Above`](https://github.com/c4s73r/Above) – Automates the search for network vulnerabilities, designed for pentesters, Red Team operators, and network security engineers.
* [`Bolt`](https://github.com/s0md3v/Bolt) – CSRF Scanner.
* [`Boofuzz`](https://github.com/jtpereyda/boofuzz) – Fuzzing engine and fuzz testing framework.
* [`celerystalk`](https://github.com/sethsec/celerystalk) – Asynchronous enumeration and vulnerability scanner that "runs all the tools on all the hosts" in a configurable manner.
* [`CVS`](https://github.com/Safe3/CVS) – Powerful and customizable vulnerability scanner based on VDSL, which can replace Nessus or Nuclei, etc.
* [`Deepfence SecretScanner`](https://github.com/deepfence/SecretScanner) – Find secrets and passwords in container images and file systems.
* [`Deepfence ThreatMapper`](https://github.com/deepfence/ThreatMapper) – Apache v2, powerful runtime vulnerability scanner for kubernetes, virtual machines and serverless.
* [`Goby`](https://gobies.org/) – The new generation of network security technology achieves rapid security emergency through the establishment of a complete asset database for the target.
* [`kube-hunter`](https://kube-hunter.aquasec.com/) – Open-source tool that runs a set of tests ("hunters") for security issues in Kubernetes clusters from either outside ("attacker's view") or inside a cluster.
* [`log4j-scan`](https://github.com/fullhunt/log4j-scan) – Fully automated, accurate, and extensive scanner for finding vulnerable log4j hosts.
* [`monsoon`](https://github.com/RedTeamPentesting/monsoon) – Very flexible and fast interactive HTTP enumeration/fuzzing.
* [`Nessus`](https://www.tenable.com/products/nessus-vulnerability-scanner) – Commercial vulnerability management, configuration, and compliance assessment platform, sold by Tenable.
* [`Netsparker Application Security Scanner`](https://www.netsparker.com/pricing/) – Application security scanner to automatically find security flaws.
* [`Netz`](https://github.com/spectralops/netz) – Discover internet-wide misconfigurations, using zgrab2 and others.
* [`Nexpose`](https://www.rapid7.com/products/nexpose/) – Commercial vulnerability and risk management assessment engine that integrates with Metasploit, sold by Rapid7.
* [`nuclei`](https://github.com/projectdiscovery/nuclei) – Fast and customizable vulnerability scanner based on simple YAML based DSL.
* [`nuclei-templates`](https://github.com/projectdiscovery/nuclei-templates) – Community curated list of templates for the nuclei engine to find security vulnerabilities.
* [`Nucleimonst3r`](https://github.com/blackhatethicalhacking/Nucleimonst3r) – Powerful vulnerability scanner that can help Bug Bounty Hunters find low hanging fruit vulnerabilities for known CVEs and exploits but also gather all the technology running behind them for further investigation for a potential target.
* [`OpenVAS`](https://www.openvas.org/) – Free software implementation of the popular Nessus vulnerability assessment system.
* [`Pompem`](https://github.com/rfunix/Pompem) – Pompem is an open source tool, which is designed to automate the search for exploits in major databases. Developed in Python, has a system of advanced search, thus facilitating the work of pentesters and ethical hackers. In its current version, performs searches in databases: Exploit-db, 1337day, Packetstorm Security.
* [`trivy`](https://github.com/aquasecurity/trivy) – Find vulnerabilities, misconfigurations, secrets, SBOM in containers, Kubernetes, code repositories, clouds and more.
* [`Vuls`](https://github.com/future-architect/vuls) – Agentless vulnerability scanner for GNU/Linux and FreeBSD, written in Go.

### Protocol Analyzers / Sniffers

**[`^        back to top        ^`](#overview)**

* [`Debookee`](http://www.iwaxx.com/debookee/) – Simple and powerful network traffic analyzer for macOS.
* [`Deepfence PacketStreamer`](https://github.com/deepfence/PacketStreamer) – High-performance remote packet capture and collection tool, distributed tcpdump for cloud native environments.
* [`Dshell`](https://github.com/USArmyResearchLab/Dshell) – Network forensic analysis framework.
* [`Live HTTP headers`](https://addons.mozilla.org/en-US/firefox/addon/http-header-live/) – Live HTTP headers is a free firefox addon to see your browser requests in real time. It shows the entire headers of the requests and can be used to find the security loopholes in implementations.
* [`netsniff-ng`](https://github.com/netsniff-ng/netsniff-ng) – Swiss army knife for network sniffing.
* [`NetworkMiner`](https://www.netresec.com/?page=NetworkMiner) – An open source network forensics tool that extracts artifacts, such as files, images, emails and passwords, from captured network traffic in PCAP files.
* [`Netzob`](https://github.com/netzob/netzob) – Reverse engineering, traffic generation and fuzzing of communication protocols.
* [`OpenFPC`](http://www.openfpc.org) – OpenFPC is a set of tools that combine to provide a lightweight full-packet network traffic recorder & buffering system. It's design goal is to allow non-expert users to deploy a distributed network traffic recorder on COTS hardware while integrating into existing alert and log management tools.
* [`PCredz`](https://github.com/lgandx/PCredz) – This tool extracts Credit card numbers, NTLM(DCE-RPC, HTTP, SQL, LDAP, etc), Kerberos (AS-REQ Pre-Auth etype 23), HTTP Basic, SNMP, POP, SMTP, FTP, IMAP, etc from a pcap file or from a live interface.
* [`sniffglue`](https://github.com/kpcyrd/sniffglue) – Secure multithreaded packet sniffer.
* [`stenographer`](https://github.com/google/stenographer) – Stenographer is a packet capture solution which aims to quickly spool all packets to disk, then provide simple, fast access to subsets of those packets.
* [`tcpdump/libpcap`](https://www.tcpdump.org/) – Common packet analyzer that runs under the command line.
* [`tcpflow`](https://github.com/simsong/tcpflow) – tcpflow is a program that captures data transmitted as part of TCP connections (flows), and stores the data in a way that is convenient for protocol analysis and debugging. Each TCP flow is stored in its own file. Thus, the typical TCP flow will be stored in two files, one for each direction. tcpflow can also process stored 'tcpdump' packet flows.
* [`Wireshark`](https://www.wireshark.org/) – Widely-used graphical, cross-platform network protocol analyzer.
* [`Xplico`](http://www.xplico.org/) – The goal of Xplico is extract from an internet traffic capture the applications data contained. For example, from a pcap file Xplico extracts each email (POP, IMAP, and SMTP protocols), all HTTP contents, each VoIP call (SIP), FTP, TFTP, and so on. Xplico isn't a network protocol analyzer. Xplico is an open source Network Forensic Analysis Tool (NFAT).

### Proxies and Machine-in-the-Middle (MITM) Tools

See also *[`Web Proxies Intercepting`](#web-proxies-intercepting)*.

**[`^        back to top        ^`](#overview)**

* [`BetterCAP`](https://www.bettercap.org/) – Modular, portable and easily extensible MITM framework.
* [`dnschef`](https://github.com/iphelix/dnschef) – Highly configurable DNS proxy for pentesters.
* [`Ettercap`](http://www.ettercap-project.org) – Comprehensive, mature suite for machine-in-the-middle attacks.
* [`evilgrade`](https://github.com/infobyte/evilgrade) – Modular framework to take advantage of poor upgrade implementations by injecting fake updates.
* [`Habu`](https://github.com/portantier/habu) – Python utility implementing a variety of network attacks, such as ARP poisoning, DHCP starvation, and more.
* [`Lambda-Proxy`](https://github.com/puresec/lambda-proxy) – Utility for testing SQL Injection vulnerabilities on AWS Lambda serverless functions.
* [`mallory`](https://github.com/justmao945/mallory) – HTTP/HTTPS proxy over SSH.
* [`Morpheus`](https://github.com/r00t-3xp10it/morpheus) – Automated ettercap TCP/IP Hijacking tool.
* [`oregano`](https://github.com/nametoolong/oregano) – Python module that runs as a machine-in-the-middle (MITM) accepting Tor client requests.
* [`SSH MITM`](https://github.com/jtesta/ssh-mitm) – Intercept SSH connections with a proxy; all plaintext passwords and sessions are logged to disk.
* [`sylkie`](https://dlrobertson.github.io/sylkie/) – Command line tool and library for testing networks for common address spoofing security vulnerabilities in IPv6 networks using the Neighbor Discovery Protocol.

### Transport Layer Security Tools

**[`^        back to top        ^`](#overview)**

* [`crackpkcs12`](https://github.com/crackpkcs12/crackpkcs12) – Multithreaded program to crack PKCS#12 files (`.p12` and `.pfx` extensions), such as TLS/SSL certificates.
* [`Geneva (Genetic Evasion)`](https://censorship.ai/) – Novel experimental genetic algorithm that evolves packet-manipulation-based censorship evasion strategies against censors.
* [`localhost.direct`](https://github.com/Upinel/localhost.direct) – Localhost with public CA signed SSL certificate.
* [`MITMEngine`](https://github.com/cloudflare/mitmengine) – Golang library for server-side detection of TLS interception events.
* [`mkcert`](https://github.com/FiloSottile/mkcert) – A simple zero-config tool to make locally trusted development certificates with any names you'd like.
* [`SSLyze`](https://github.com/nabla-c0d3/sslyze) – Fast and comprehensive TLS/SSL configuration analyzer to help identify security mis-configurations.
* [`testssl.sh`](https://github.com/drwetter/testssl.sh) – Command line tool which checks a server's service on any port for the support of TLS/SSL ciphers, protocols as well as some cryptographic flaws.
* [`tls_prober`](https://github.com/WestpointLtd/tls_prober) – Fingerprint a server's SSL/TLS implementation.

### VPN

**[`^        back to top        ^`](#overview)**

* [`Firezone`](https://github.com/firezone/firezone) – Open-source VPN server and egress firewall for Linux built on WireGuard that makes it simple to manage secure remote access to your company's private networks. Firezone is easy to set up (all dependencies are bundled thanks to Chef Omnibus), secure, performant, and self hostable.
* [`Headscale`](https://github.com/juanfont/headscale) – Open source, self-hosted implementation of the Tailscale control server.
* [`Innernet`](https://github.com/tonarino/innernet) – Free Software private network system that uses WireGuard under the hood.
* [`IPsec VPN Server Auto Setup Scripts`](https://github.com/hwdsl2/setup-ipsec-vpn) – Scripts to build your own IPsec VPN server.
* [`Nebula`](https://github.com/slackhq/nebula) – Completely open source and self-hosted, scalable overlay networking tool.
* [`OpenVPN`](https://openvpn.net/) – OpenVPN is an open source software application that implements virtual private network (VPN) techniques for creating secure point-to-point or site-to-site connections in routed or bridged configurations and remote access facilities. It uses a custom security protocol that utilizes SSL/TLS for key exchange.
* [`OpenZITI`](https://openziti.github.io/) – Open source initiative focused on bringing Zero Trust to any application via an overlay network.
* [`Proxy Workbench`](https://github.com/DavidVoitenko/proxy-workbench) – Free, open-source VPN and proxy app that finds public servers itself, checks them on your device and switches when one stops.
* [`Tailscale`](https://tailscale.com/) – Managed freemium mesh VPN service built on top of WireGuard.
* [`tinc`](https://tinc-vpn.org/) – Free Software mesh VPN implemented entirely in userspace.
* [`WireGuard Manager`](https://wg.vpnsmith.com/) – Hosted web panel to manage WireGuard peers across several servers, with key generation, per-device configs and QR codes. Free for up to 3 peers, paid plan beyond.

### Wireless Network Tools

**[`^        back to top        ^`](#overview)**

* [`Aircrack-ng`](https://www.aircrack-ng.org/) – Set of tools for auditing wireless networks.
* [`Airgeddon`](https://github.com/v1s1t0r1sh3r3/airgeddon) – Multi-use bash script for Linux systems to audit wireless networks.
* [`BoopSuite`](https://github.com/MisterBianco/BoopSuite) – Suite of tools written in Python for wireless auditing.
* [`Bully`](http://git.kali.org/gitweb/?p=packages/bully.git;a=summary) – Implementation of the WPS brute force attack, written in C.
* [`Cowpatty`](https://github.com/joswr1ght/cowpatty) – Brute-force dictionary attack against WPA-PSK.
* [`Fluxion`](https://github.com/FluxionNetwork/fluxion) – Suite of automated social engineering based WPA attacks.
* [`infernal-twin`](https://github.com/entropy1337/infernal-twin) – Automated wireless hacking tool.
* [`Kismet`](https://kismetwireless.net/) – Wireless network detector, sniffer, and IDS.
* [`KRACK Detector`](https://github.com/securingsam/krackdetector) – Detect and prevent KRACK attacks in your network.
* [`krackattacks-scripts`](https://github.com/vanhoefm/krackattacks-scripts) – WPA2 Krack attack scripts.
* [`PSKracker`](https://github.com/soxrok2212/PSKracker) – Collection of WPA/WPA2/WPS default algorithms, password generators, and PIN generators written in C.
* [`pwnagotchi`](https://github.com/evilsocket/pwnagotchi) – Deep reinforcement learning based AI that learns from the Wi-Fi environment and instruments BetterCAP in order to maximize the WPA key material captured.
* [`Reaver`](https://github.com/t6x/reaver-wps-fork-t6x) – Brute-force attack tool targeting Wi-Fi Protected Setup (WPS) registrar PINs to recover WPA/WPA2 passphrases.
* [`WiFi Pineapple`](https://www.wifipineapple.com/) – Wireless auditing and penetration testing platform.
* [`wifi-arsenal`](https://github.com/0x90/wifi-arsenal) – Resources for Wi-Fi Pentesting.
* [`WiFi-Pumpkin`](https://github.com/P0cL4bs/WiFi-Pumpkin) – Framework for rogue Wi-Fi access point attack.
* [`Wifite`](https://github.com/derv82/wifite) – Automated wireless attack tool.

------

## Open Sources Intelligence (OSINT)

See also *[`awesome-osint`](https://github.com/jivoi/awesome-osint)*.

**[`^        back to top        ^`](#overview)**

* [`bbot`](https://github.com/blacklanternsecurity/bbot) – OSINT automation for hackers.
* [`creepy`](https://github.com/ilektrojohn/creepy) – Geolocation OSINT tool.
* [`DataSploit`](https://github.com/upgoingstar/datasploit) – OSINT visualizer utilizing Shodan, Censys, Clearbit, EmailHunter, FullContact, and Zoomeye behind the scenes.
* [`Depix`](https://github.com/beurtschipper/Depix) – Tool for recovering passwords from pixelized screenshots (by de-pixelating text).
* [`Facebook Friend List Scraper`](https://github.com/narkopolo/fb_friend_list_scraper) – Tool to scrape names and usernames from large friend lists on Facebook, without being rate limited.
* [`gOSINT`](https://github.com/Nhoya/gOSINT) – OSINT tool with multiple modules and a telegram scraper.
* [`GyoiThon`](https://github.com/gyoisamurai/GyoiThon) – GyoiThon is an Intelligence Gathering tool using Machine Learning.
* [`image-match`](https://github.com/ascribe/image-match) – Quickly search over billions of images.
* [`Intrigue`](http://intrigue.io) – Automated OSINT & Attack Surface discovery framework with powerful API, UI and CLI.
* [`Maltego`](https://www.maltego.com/) – Proprietary software for open sources intelligence and forensics.
* [`PacketTotal`](https://packettotal.com/) – Simple, free, high-quality packet capture file analysis facilitating the quick detection of network-borne malware (using Zeek and Suricata IDS signatures under the hood).
* [`Recon-ng`](https://github.com/lanmaster53/recon-ng) – Recon-ng is a full-featured Web Reconnaissance framework written in Python. Recon-ng has a look and feel similar to the Metasploit Framework.
* [`Skiptracer`](https://github.com/xillwillx/skiptracer) – OSINT scraping framework that utilizes basic Python webscraping (BeautifulSoup) of PII paywall sites to compile passive information on a target on a ramen noodle budget.
* [`sn0int`](https://github.com/kpcyrd/sn0int) – Semi-automatic OSINT framework and package manager.
* [`Sn1per`](https://github.com/1N3/Sn1per) – Automated Pentest Recon Scanner.
* [`Spiderfoot`](https://github.com/smicallef/spiderfoot) – Multi-source OSINT automation tool with a Web UI and report visualizations.
* [`surfraw`](https://github.com/kisom/surfraw) – Fast UNIX command line interface to a variety of popular WWW search engines.
* [`z-cam`](https://github.com/sankethj/z-cam) – The First Python Compatible Camera Hacking Tool.

### Dorking tools

**[`^        back to top        ^`](#overview)**

* [`BinGoo`](https://github.com/Hood3dRob1n/BinGoo) – GNU/Linux bash based Bing and Google Dorking Tool.
* [`dork-cli`](https://github.com/jgor/dork-cli) – Command line Google dork tool.
* [`dorkbot`](https://github.com/utiso/dorkbot) – Command-line tool to scan Google (or other) search results for vulnerabilities.
* [`dorks`](https://github.com/USSCltd/dorks) – Google hack database automation tool.
* [`fast-recon`](https://github.com/DanMcInerney/fast-recon) – Perform Google dorks against a domain.
* [`git-hound`](https://github.com/tillson/git-hound) – Reconnaissance tool for GitHub code search. Scans for exposed API keys across all of GitHub, not just known repos and orgs.
* [`github-dorks`](https://github.com/techgaun/github-dorks) – CLI tool to scan GitHub repos/organizations for potential sensitive information leaks.
* [`GooDork`](https://github.com/k3170makan/GooDork) – Command line Google dorking tool.
* [`Google Hacking Database`](https://www.exploit-db.com/google-hacking-database/) – Database of Google dorks; can be used for recon.
* [`pagodo`](https://github.com/opsdisk/pagodo) – Automate Google Hacking Database scraping.
* [`snitch`](https://github.com/Smaash/snitch) – Information gathering via dorks.

### Email, phone search and analysis tools

**[`^        back to top        ^`](#overview)**

* [`email2phonenumber`](https://github.com/martinvigo/email2phonenumber) – OSINT tool to obtain a target's phone number just by having his email address.
* [`EmailFinder`](https://github.com/Josue87/EmailFinder) – Search emails from a domain through search engines.
* [`enola`](https://github.com/TheYahya/enola) – This is [Sherlock](https://github.com/sherlock-project/sherlock)'s sister Enola, Modern shiny CLI tool written with Golang to help you: 🔎 Hunt down social media accounts by username across social networks.
* [`experte.com`](https://www.experte.com/email-finder) – Free Email Search.
* [`findemail.io`](https://findemail.io/) – Find email addresses from any company.
* [`Hunter.io`](https://hunter.io/) – Web search interface for discovering email addresses and organizational details associated with a domain.
* [`Infoga`](https://github.com/m4ll0k/Infoga) – Email OSINT tool for gathering email account information from public sources.
* [`Moriarty-Project`](https://github.com/AzizKpln/Moriarty-Project) – this tool gives information about the phone number that you entered.
* [`SimplyEmail`](https://github.com/SimplySecurity/SimplyEmail) – Email recon made fast and easy.
* [`snov.io`](https://snov.io/email-finder) – Find any email. Anywhere.
* [`UserSearch`](https://usersearch.com/) – Email, phone and username research with premium OSINT data from multiple providers; full access requires an account and premium data is paid.
* [`WhatBreach`](https://github.com/Ekultek/WhatBreach) – Search email addresses and discover all known breaches that this email has been seen in, and download the breached database if it is publicly available.

### Metadata harvesting and analysis

**[`^        back to top        ^`](#overview)**

* [`FOCA (Fingerprinting Organizations with Collected Archives)`](https://www.elevenpaths.com/labstools/foca/) – Automated document harvester that searches Google, Bing, and DuckDuckGo to find and extrapolate internal company organizational structures.
* [`metagoofil`](https://github.com/laramies/metagoofil) – Metadata harvester.
* [`theHarvester`](https://github.com/laramies/theHarvester) – E-mail, subdomain and people names harvester.

### Network device discovery tools

**[`^        back to top        ^`](#overview)**

* [`Censys`](https://www.censys.io/) – Collects data on hosts and websites through daily ZMap and ZGrab scans.
* [`Shodan`](https://www.shodan.io/) – World's first search engine for Internet-connected devices.
* [`ZoomEye`](https://www.zoomeye.org/) – Search engine for cyberspace that lets the user find specific network components.

### OSINT Online Resources

**[`^        back to top        ^`](#overview)**

* [`bugmenot`](https://bugmenot.com/) – Find and share logins, see if the bugmenot community has shared any logins for it.
* [`CertGraph`](https://github.com/lanrat/certgraph) – Crawls a domain's SSL/TLS certificates for its certificate alternative names.
* [`Extract Images`](https://extract.pics/) – Extract Images from any public website by using a virtual browser.
* [`HostHunter`](https://github.com/SpiderLabs/HostHunter) – Recon tool for discovering hostnames using OSINT techniques.
* [`iHUNT Intelligence FRAMEWORK`](https://nitinpandey.in/ihunt/) – Focuses on gathering information from free and open-source tools or resources. The intention is to help people find free and open source combined OSINT, GEOINT, SOCMINT and HUMINT resources for research or practice purposes, especially Law Enforcement and Intelligence Officers.
* [`investigator`](https://github.com/abhijithb200/investigator) – Online handy-recon tool.
* [`NetAPI`](https://netapi.com/datasets-all-domains/) – Daily datasets of all registered domains in 1,400+ TLDs with nameservers, IP, registrar and WHOIS dates, plus daily lists of the domains registered and deleted in the last 24 hours.
* [`NetBootcamp OSINT Tools`](http://netbootcamp.org/osinttools/) – Collection of OSINT links and custom Web interfaces to other services.
* [`OSINT Framework`](https://osintframework.com/) – Collection of various OSINT tools broken out by category.
* [`Telegram Channel Viewer`](https://scrapingrabbit.com/free-tools/telegram-channel-viewer) – Shows a public Telegram channel without an account or the app: subscriber count, description and newest posts with views and links, with CSV export.
* [`whatsmyname`](https://whatsmyname.app/) – This tool allows you to enumerate usernames across many websites.
* [`WiGLE.net`](https://wigle.net/) – Information about wireless networks world-wide, with user-friendly desktop and web applications.

### Source code repository searching tools

See also *[`Web Accessible Source Code Ripping Tools`](#web-accessible-source-code-ripping-tools)*.

**[`^        back to top        ^`](#overview)**

* [`Gitleaks`](https://github.com/gitleaks/gitleaks) – Fast, lightweight SAST tool for detecting and preventing hardcoded secrets like passwords, API keys, and tokens in Git repositories.
* [`Nosey Parker`](https://github.com/praetorian-inc/noseyparker) – Command-line program that finds secrets and sensitive information in textual data and Git history.
* [`tartufo`](https://github.com/godaddy/tartufo) – Searches through git repositories for secrets, digging deep into commit history and branches. This is effective at finding secrets accidentally committed. tartufo also can be used by git pre-commit scripts to screen changes for secrets before they are committed to the repository.
* [`TruffleHog`](https://github.com/trufflesecurity/trufflehog) – Find, verify, and analyze leaked credentials across Git repositories, filesystems, S3 buckets, and CI/CD logs.
* [`vcsmap`](https://github.com/melvinsh/vcsmap) – Plugin-based tool to scan public version control systems for sensitive information.
* [`Yar`](https://github.com/Furduhlutur/yar) – Clone git repositories to search through the whole commit history in order of commit time for secrets, tokens, or passwords.

### Web application and resource analysis tools

**[`^        back to top        ^`](#overview)**

* [`BlindElephant`](http://blindelephant.sourceforge.net/) – Web application fingerprinter.
* [`es-chromium`](https://eyalsec.com/tools/es-chromium) – Online DOM XSS scanner that shows where URL data reaches HTML or script in a page.
* [`EyeWitness`](https://github.com/ChrisTruncer/EyeWitness) – Tool to take screenshots of websites, provide some server header info, and identify default credentials if possible.
* [`gateryx`](https://github.com/eva-ics/gateryx) – A Web Application Firewall (WAF) solution which delivers a fully integrated, high-security web gateway by combining a next-generation reverse proxy and a modern identity provider into a single, streamlined product. Built on fast, battle-tested elliptic-curve cryptography (P-256), it provides passwordless Passkey authentication, ES256-signed JWT and OIDC tokens, and ECDSA-secured administrative access.
* [`VHostScan`](https://github.com/codingo/VHostScan) – Virtual host scanner that performs reverse lookups, can be used with pivot tools, detect catch-all scenarios, aliases and dynamic default pages.
* [`wafw00f`](https://github.com/EnableSecurity/wafw00f) – Identifies and fingerprints Web Application Firewall (WAF) products.
* [`Wappalyzer`](https://www.wappalyzer.com/) – Wappalyzer uncovers the technologies used on websites.
* [`webscreenshot`](https://github.com/maaaaz/webscreenshot) – Simple script to take screenshots of websites from a list of sites.
* [`WhatWaf`](https://github.com/Ekultek/WhatWaf) – Detect and bypass web application firewalls and protection systems.
* [`WhatWeb`](https://github.com/urbanadventurer/WhatWeb) – Website fingerprinter.

------

## Operating Systems

See also *[`PEASS-ng`](https://github.com/peass-ng/PEASS-ng)* – Here you will find privilege escalation tools for Windows and Linux/Unix* and MacOS. These tools search for possible local privilege escalation paths that you could exploit and print them to you with nice colors so you can recognize the misconfigurations easily.

### Linux

**[`^        back to top        ^`](#overview)**

* [`Bashark`](https://github.com/redcode-labs/Bashark) – Aids pentesters and security researchers during the post-exploitation phase of security audit.
* [`boring`](https://github.com/alebeck/boring) – The `boring` SSH tunnel manager.
* [`checksec.sh`](https://www.trapkit.de/tools/checksec.html) – Shell script designed to test what standard Linux OS and PaX security features are being used.
* [`Fenrir`](https://github.com/Neo23x0/Fenrir) – Simple IOC scanner bash script.
* [`GTFOBins`](https://gtfobins.github.io/) – Curated list of Unix binaries that can be used to bypass local security restrictions in misconfigured systems.
* [`GTFONow`](https://github.com/Frissi0n/GTFONow) – Automatic privilege escalation for misconfigured capabilities, sudo and suid binaries using GTFOBins.
* [`How-To-Secure-A-Linux-Server`](https://github.com/imthenachoman/How-To-Secure-A-Linux-Server) – An evolving how-to guide for securing a Linux server.
* [`Hwacha`](https://github.com/n00py/Hwacha) – Post-exploitation tool to quickly execute payloads via SSH on one or more Linux systems simultaneously.
* [`LinEnum`](https://github.com/rebootuser/LinEnum) – Scripted Local Linux Enumeration & Privilege Escalation Checks.
* [`LinPEAS`](https://github.com/peass-ng/PEASS-ng/tree/master/linPEAS) – LinPEAS is a script that search for possible paths to escalate privileges on Linux/Unix*/MacOS hosts.
* [`Linux Exploit Suggester`](https://github.com/PenturaLabs/Linux_Exploit_Suggester) – Heuristic reporting on potentially viable exploits for a given GNU/Linux system.
* [`linux-private-i`](https://github.com/rtcrowley/linux-private-i) – Linux bash tool for Enumeration & Privilege Escalation.
* [`Linux-Privilege-Escalation`](https://github.com/Ignitetechnologies/Linux-Privilege-Escalation) – This cheatsheet is aimed at the OSCP aspirants to help them understand the various methods of Escalating Privilege on Linux based Machines and CTFs with examples.
* [`linux-smart-enumeration`](https://github.com/diego-treitos/linux-smart-enumeration) – Linux enumeration tool for pentesting and CTFs with verbosity levels.
* [`linuxprivchecker`](https://github.com/sleventyeleven/linuxprivchecker) – Linux Privilege Escalation Check Script.
* [`LOLBAS (Living Off The Land Binaries and Scripts)`](https://lolbas-project.github.io/) – Documents binaries, scripts, and libraries that can be used for "Living Off The Land" techniques, i.e., binaries that can be used by an attacker to perform actions beyond their original purpose.
* [`Lynis`](https://cisofy.com/lynis/) – Auditing tool for UNIX-based systems.
* [`Postenum`](https://github.com/mbahadou/postenum) – Shell script used for enumerating possible privilege escalation opportunities on a local GNU/Linux system.
* [`PwnKit`](https://github.com/ly4k/PwnKit) – Self-contained exploit for CVE-2021-4034 – Pkexec Local Privilege Escalation.
* [`pyBackdoor`](https://github.com/xp4xbox/Python-Backdoor) – a cross-platform (Windows/Linux/MacOS) yet simple and powerful backdoor/reverse tcp/RAT made in Python3 which contains many features such as multi-client support.
* [`RecoverPy`](https://github.com/PabloLec/RecoverPy) – Interactively find and recover deleted or overwritten files from your terminal.
* [`SSH-Harvester`](https://github.com/jm33-m0/SSH-Harvester) – Harvest passwords automatically from OpenSSH server.
* [`unix-privesc-check`](https://github.com/pentestmonkey/unix-privesc-check) – Shell script to check for simple privilege escalation vectors on UNIX systems.

#### Linux Online Resources

**[`^        back to top        ^`](#overview)**

* [`chmod calculator`](https://chmodcommand.com/) – Chmod calculator allows you to quickly generate permissions in numerical and symbolic formats. All extra options are included (recursive, sticky, etc). You'll be ready to copy paste your chmod command into your terminal in seconds.
* [`crontab.guru`](https://crontab.guru/) – The quick and simple editor for cron schedule expressions.
* [`Data Storage Converter`](https://www.unitconverters.net/data-storage-converter.html) – Popular data storage unit conversions.
* [`explainshell`](https://explainshell.com/) – Write down a command-line to see the help text that matches each argument.
* [`LDAP TS Converter`](https://www.epochconverter.com/ldap) – LDAP, Active Directory & Filetime Timestamp Converter.
* [`Unix TS Converter`](https://www.epochconverter.com/) – Epoch & Unix Timestamp Conversion Tools.

### macOS

**[`^        back to top        ^`](#overview)**

* [`Bella`](https://github.com/kdaoudieh/Bella) – Pure Python post-exploitation data mining and remote administration tool for macOS.
* [`BlockBlock`](https://objective-see.com/products/blockblock.html) – Monitors common persistence locations and alerts whenever a persistent component is added.
* [`EvilOSX`](https://github.com/Marten4n6/EvilOSX) – Modular RAT that uses numerous evasion and exfiltration techniques out-of-the-box.
* [`LuLu`](https://objective-see.com/products/lulu.html) – Free macOS firewall.
* [`macOS Fortress`](https://github.com/essandess/macOS-Fortress) – Automated configuration of kernel-level, OS-level, and client-level security features.
* [`Santa`](https://github.com/google/santa) – Keep track of binaries that are naughty or nice in an allow/deny-listing system for macOS.
* [`Stronghold`](https://github.com/alichtman/stronghold) – Easily configure macOS security settings from the terminal.

### Online Operating Systems Resources

**[`^        back to top        ^`](#overview)**

* [`DistroWatch.com's Security Category`](https://distrowatch.com/search.php?category=Security) – Website dedicated to talking about, reviewing, and keeping up to date with open source operating systems.

### Operating System Distributions

**[`^        back to top        ^`](#overview)**

* [`Android Tamer`](https://androidtamer.com/) – Distribution built for Android security professionals that includes tools required for Android security testing.
* [`ArchStrike`](https://archstrike.org/) – Arch GNU/Linux repository for security professionals and enthusiasts.
* [`AttifyOS`](https://github.com/adi0x90/attifyos) – GNU/Linux distribution focused on tools useful during Internet of Things (IoT) security assessments.
* [`BlackArch`](https://www.blackarch.org/) – Arch GNU/Linux-based distribution for penetration testers and security researchers.
* [`Buscador`](https://inteltechniques.com/buscador/) – GNU/Linux virtual machine that is pre-configured for online investigators.
* [`CAINE (Computer Aided Investigative Environment)`](https://caine-live.net/) – Italian GNU/Linux live distribution that pre-packages numerous digital forensics tools.
* [`Kali`](https://www.kali.org/) – Rolling Debian-based GNU/Linux distribution designed for penetration testing and digital forensics.
* [`Network Security Toolkit (NST)`](http://networksecuritytoolkit.org/) – Fedora-based GNU/Linux bootable live Operating System designed to provide easy access to best-of-breed open source network security applications.
* [`Parrot`](https://parrotlinux.org/) – Distribution similar to Kali, with support for multiple hardware architectures.
* [`PentestBox`](https://pentestbox.org/) – Open source pre-configured portable penetration testing environment for the Windows Operating System.
* [`Qubes OS`](https://www.qubes-os.org/) – Qubes OS is a free and open-source security-oriented operating system meant for single-user desktop computing.
* [`Tails`](https://tails.net/) – Tails is a portable operating system that protects against surveillance and censorship.
* [`The Pentesters Framework`](https://github.com/trustedsec/ptf) – Distro organized around the Penetration Testing Execution Standard (PTES), providing a curated collection of utilities that omits less frequently used utilities.
* [`tsurugi`](https://tsurugi-linux.org/) – heavily customized Linux distribution that designed to support DFIR investigations, malware analysis and OSINT activities.
* [`Whonix`](https://www.whonix.org) – Operating System designed for anonymity.

### Windows

See also *[`Awesome Windows Domain Hardening`](https://github.com/PaulSec/awesome-windows-domain-hardening)* – A curated list of awesome Security Hardening techniques for Windows.

**[`^        back to top        ^`](#overview)**

* [`Active Directory and Privilege Escalation (ADAPE)`](https://github.com/hausec/ADAPE-Script) – Umbrella script that automates numerous useful PowerShell modules to discover security misconfigurations and attempt privilege escalation against Active Directory.
* [`Active Directory Control Paths`](https://github.com/ANSSI-FR/AD-control-paths) – Visualize and graph Active Directory permission configs.
* [`ADACLScanner`](https://github.com/canix1/ADACLScanner) – A tool with GUI used to create reports of access control lists (DACLs) and system access control lists (SACLs) in Active Directory.
* [`ADPulse`](https://github.com/dievus/ADPulse) – Active Directory Vulnerability Scanner.
* [`adscan`](https://github.com/ADScanPro/adscan) – A pentesting tool focused on automating collection, enumeration and common attack paths in Active Directory. It provides an interactive CLI with a wide range of commands to streamline internal audits and AD-focused pentests.
* [`BloodHound`](https://github.com/SpecterOps/BloodHound) – Graphical Active Directory and Entra ID attack path management and trust relationship explorer.
* [`bloodyAD`](https://github.com/CravateRouge/bloodyAD) – Active Directory privilege escalation Swiss Army knife built on clean LDAP/SAMR/LSAD calls without Windows dependencies.
* [`Certipy`](https://github.com/ly4k/Certipy) – Offensive tool for enumerating and abusing Active Directory Certificate Services (ADCS) misconfigurations (ESC1-ESC15).
* [`CobaltStrikeScan`](https://github.com/Apr4h/CobaltStrikeScan) – Scan files or process memory for Cobalt Strike beacons and parse their configuration.
* [`Coercer`](https://github.com/p0dalirius/Coercer) – Python script to automatically coerce a Windows server to authenticate to an arbitrary machine via MS-EFSR, MS-RPRN, MS-DFSNM, and MS-FSRVP.
* [`Commando VM`](https://github.com/fireeye/commando-vm) – Automated installation of over 140 Windows software packages for penetration testing and red teaming.
* [`Covenant`](https://github.com/cobbr/Covenant) – ASP .NET Core application that serves as a collaborative command and control platform for red teamers.
* [`ctftool`](https://github.com/taviso/ctftool) – Interactive Collaborative Translation Framework (CTF) exploration tool capable of launching cross-session edit session attacks.
* [`DeathStar`](https://github.com/byt3bl33d3r/DeathStar) – Python script that uses Empire's RESTful API to automate gaining Domain Admin rights in Active Directory environments.
* [`DomainPasswordSpray`](https://github.com/dafthack/DomainPasswordSpray) – Tool written in PowerShell to perform a password spray attack against users of a domain.
* [`Empire`](https://github.com/BC-SECURITY/Empire) – Post-exploitation and adversary emulation framework supporting PowerShell, C#, and Python 3 agents.
* [`Evil-WinRM`](https://github.com/Hackplayers/evil-winrm) – Ultimate WinRM shell for hacking and pentesting Windows Remote Management services with in-memory PowerShell and C# loading.
* [`ExtractBitlockerKeys`](https://github.com/Zamanry/ExtractBitlockerKeys) – A system administration or post-exploitation script to automatically extract the bitlocker recovery keys from a domain.
* [`Fibratus`](https://github.com/rabbitstack/fibratus) – Tool for exploration and tracing of the Windows kernel.
* [`gMSADumper`](https://github.com/Zamanry/gMSADumper) – Lists who can read any gMSA password blobs and parses them if the current user has access.
* [`HardenTools`](https://github.com/securitywithoutborders/hardentools) – Utility that disables a number of risky Windows features.
* [`Inveigh`](https://github.com/Kevin-Robertson/Inveigh) – Windows PowerShell ADIDNS/LLMNR/mDNS/NBNS spoofer/machine-in-the-middle tool.
* [`Kerbrute`](https://github.com/ropnop/kerbrute) – Go tool to quickly brute-force and enumerate valid Active Directory accounts through Kerberos Pre-Authentication.
* [`LAPSDumper`](https://github.com/Zamanry/LAPSDumper) – Dumping LAPS from Python.
* [`LaZagne`](https://github.com/AlessandroZ/LaZagne) – Credentials recovery project.
* [`MailSniper`](https://github.com/dafthack/MailSniper) – Modular tool for searching through email in a Microsoft Exchange environment, gathering the Global Address List from Outlook Web Access (OWA) and Exchange Web Services (EWS), and more.
* [`mimikatz`](http://blog.gentilkiwi.com/mimikatz) – Credentials extraction tool for Windows operating system.
* [`NauthNRPC`](https://github.com/sud0Ru/NauthNRPC) – Enumerate Domain Users Without Authentication.
* [`NotRuler`](https://github.com/sensepost/notruler) – Detect both client-side rules and VBScript enabled forms used by the Ruler attack tool.
* [`PingCastle`](https://www.pingcastle.com/) – Active Directory vulnerability detection and reporting tool.
* [`PlumHound`](https://github.com/PlumHound/PlumHound) – Utilize BloodHoundAD's pathfinding engine to identify Active Directory security vulnerabilities.
* [`PowerSploit`](https://github.com/PowerShellMafia/PowerSploit) – PowerShell Post-Exploitation Framework.
* [`redsnarf`](https://github.com/nccgroup/redsnarf) – Post-exploitation tool for retrieving password hashes and credentials from Windows workstations, servers, and domain controllers.
* [`Responder`](https://github.com/SpiderLabs/Responder) – Link-Local Multicast Name Resolution (LLMNR), NBT-NS, and mDNS poisoner.
* [`RID_ENUM`](https://github.com/trustedsec/ridenum) – Python script that can enumerate all users from a Windows Domain Controller and crack those user's passwords using brute-force.
* [`Rubeus`](https://github.com/GhostPack/Rubeus) – Toolset for raw Kerberos interaction and abuses.
* [`Ruler`](https://github.com/sensepost/ruler) – Abuses client-side Outlook features to gain a remote shell on a Microsoft Exchange server.
* [`RunasCs`](https://github.com/antonioCoco/RunasCs) – C# utility to run specific processes with different user permissions than the current user, bypassing standard `runas.exe` limitations.
* [`Sandboxie`](https://www.sandboxie.com/) – Free and open source general purpose Windows application sandboxing utility.
* [`SauronEye`](https://github.com/vivami/SauronEye) – Search tool to find specific files containing specific words, i.e. files containing passwords.
* [`SCOMDecrypt`](https://github.com/nccgroup/SCOMDecrypt) – Retrieve and decrypt RunAs credentials stored within Microsoft System Center Operations Manager (SCOM) databases.
* [`Sigcheck`](https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck) – Audit a Windows host's root certificate store against Microsoft's Certificate Trust List.
* [`SprayingToolkit`](https://github.com/byt3bl33d3r/SprayingToolkit) – Scripts to make password spraying attacks against Lync/S4B, Outlook Web Access (OWA) and Office 365 (O365) a lot quicker, less painful and more efficient.
* [`Sticky Keys Slayer`](https://github.com/linuz/Sticky-Keys-Slayer) – Scans for accessibility tools backdoors via RDP.
* [`Sysinternals Suite`](https://learn.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite) – The Sysinternals Troubleshooting Utilities.
* [`ToxicEye`](https://github.com/LimerBoy/ToxicEye) – Program for remote control of windows computers via telegram bot. Written in C#.
* [`wePWNise`](https://labs.mwrinfosecurity.com/tools/wepwnise/) – Generates architecture independent VBA code to be used in Office documents or templates and automates bypassing application control and exploit mitigation software.
* [`Windows Credentials Editor`](https://www.ampliasecurity.com/research/windows-credentials-editor/) – Inspect logon sessions and add, change, list, and delete associated credentials, including Kerberos tickets.
* [`Windows Exploit Suggester`](https://github.com/GDSSecurity/Windows-Exploit-Suggester) – Detects potential missing patches on the target.
* [`Windows Secure Host Baseline`](https://github.com/nsacyber/Windows-Secure-Host-Baseline) – Group Policy objects, compliance checks, and configuration tools.
* [`WinPwn`](https://github.com/SecureThisShit/WinPwn) – Internal penetration test script to perform local and domain reconnaissance, privilege escalation and exploitation.
* [`WMI Monitor`](https://github.com/realparisi/WMI_Monitor) – Log newly created WMI consumers and processes.

------

## Penetration Testing

See also *[`Awesome Pentest`](https://github.com/enaqx/awesome-pentest)* – Collection of awesome penetration testing resources, tools and other shiny things.

See also *[`Awesome Pentest Cheat Sheets`](https://github.com/coreb1t/awesome-pentest-cheat-sheets)* – Collection of the cheat sheets useful for pentesting.

See also 🦊 *[`Fox Cheat Sheet – Penetration Testing`](https://github.com/kraloveckey/fox)* – Companion collection of 70+ offensive security playbooks, practical command cheat sheets, and bug bounty one-liners.

### Additional Penetration Tools

**[`^        back to top        ^`](#overview)**

* [`arsenal`](https://github.com/Orange-Cyberdefense/arsenal) – is just a quick inventory, reminder and launcher for pentest commands.
* [`rsg`](https://github.com/mthbernardes/rsg) – A tool to generate various ways to do a reverse shell.
* [`SSH-Snake`](https://github.com/MegaManSec/SSH-Snake) – Self-propagating, self-replicating, file-less script that automates the post-exploitation task of SSH private key and host discovery.
* [`SUDO_KILLER`](https://github.com/TH3xACE/SUDO_KILLER) – A tool designed to exploit a privilege escalation vulnerability in the sudo program on Unix-like systems. It takes advantage of a specific misconfiguration or flaw in sudo to gain elevated privileges on the system, essentially allowing a regular user to execute commands as the root user.

### Online Penetration Testing Resources

**[`^        back to top        ^`](#overview)**

* [`Metasploit Unleashed`](https://www.offensive-security.com/metasploit-unleashed/) – Free Offensive Security Metasploit course.
* [`MITRE's Adversarial Tactics, Techniques & Common Knowledge (ATT&CK)`](https://attack.mitre.org/) – Curated knowledge base and model for cyber adversary behavior.
* [`offsec.tools`](https://offsec.tools/) – A vast collection of security tools for bug bounty, pentest and red teaming.
* [`Open Web Application Security Project (OWASP)`](https://owasp.org/) – Worldwide not-for-profit charitable organization focused on improving the security of especially Web-based and Application-layer software.
* [`Penetration Testing Execution Standard (PTES)`](http://www.pentest-standard.org/) – Documentation designed to provide a common language and scope for performing and reporting the results of a penetration test.
* [`Penetration Testing Framework (PTF)`](http://www.vulnerabilityassessment.co.uk/Penetration%20Test.html) – Outline for performing penetration tests compiled as a general framework usable by vulnerability analysts and penetration testers alike.
* [`pentest-book`](https://github.com/six2dez/pentest-book) – This book contains a bunch of info, scripts and knowledge used during pentests.
* [`PENTEST-WIKI`](https://github.com/nixawk/pentest-wiki) – Free online security knowledge library for pentesters and researchers.
* [`XSS-Payloads`](http://www.xss-payloads.com) – Resource dedicated to all things XSS (cross-site), including payloads, tools, games, and documentation.

### Passwords

**[`^        back to top        ^`](#overview)**

* [`Hive Systems Password Table`](https://www.hivesystems.io/blog/are-your-passwords-in-the-green) – Checking, Are Your Passwords in the Green?
* [`Password Manager Resources`](https://github.com/apple/password-manager-resources) – Collaborative, crowd-sourced data and code to make password management better.
* [`weakpass`](https://weakpass.com/wordlist) – For any kind of bruteforce find wordlists.

### Penetration Testing Report Templates

**[`^        back to top        ^`](#overview)**

* [`OffSec-Reporting`](https://github.com/Syslifters/OffSec-Reporting) – Offensive Security OSCP, OSWP, OSEP, OSWA, OSWE, OSED, OSMR, OSEE, OSDA Exam and Lab Reporting / Note-Taking Tool.
* [`Public Pentesting Reports`](https://github.com/juliocesarfort/public-pentesting-reports) – Curated list of public penetration test reports released by several consulting firms and academic security groups.
* [`T&VS Pentesting Report Template`](https://www.testandverification.com/wp-content/uploads/template-penetration-testing-report-v03.pdf) – Pentest report template provided by Test and Verification Services, Ltd.
* [`Web Application Security Assessment Report Template`](http://lucideus.com/pdf/stw.pdf) – Sample Web application security assessment reporting template provided by Lucideus.

------

## Physical Access Tools

See also *[`Awesome Lockpicking`](https://github.com/fabacab/awesome-lockpicking)* – A curated list of resources related to the security and compromise of locks, safes, and keys.

**[`^        back to top        ^`](#overview)**

* [`AT Commands`](https://atcommands.org/) – Use AT commands over an Android device's USB port to rewrite device firmware, bypass security mechanisms, exfiltrate sensitive information, perform screen unlocks, and inject touch events.
* [`Bash Bunny`](https://www.hak5.org/gear/bash-bunny) – Local exploit delivery tool in the form of a USB thumbdrive in which you write payloads in a DSL called BunnyScript.
* [`LAN Turtle`](https://lanturtle.com/) – Covert "USB Ethernet Adapter" that provides remote access, network intelligence gathering, and MITM capabilities when installed in a local network.
* [`Packet Squirrel`](https://www.hak5.org/gear/packet-squirrel) – Ethernet multi-tool designed to enable covert remote access, painless packet captures, and secure VPN connections with the flip of a switch.
* [`PCILeech`](https://github.com/ufrisk/pcileech) – Uses PCIe hardware devices to read and write from the target system memory via Direct Memory Access (DMA) over PCIe.
* [`Poisontap`](https://samy.pl/poisontap/) – Siphons cookies, exposes internal (LAN-side) router and installs web backdoor on locked computers.
* [`Proxmark3`](https://proxmark3.com/) – RFID/NFC cloning, replay, and spoofing toolkit often used for analyzing and attacking proximity cards/readers, wireless keys/keyfobs, and more.
* [`Thunderclap`](https://thunderclap.io/) – Open source I/O security research platform for auditing physical DMA-enabled hardware peripheral ports.
* [`USB Rubber Ducky`](http://usbrubberducky.com/) – Customizable keystroke injection attack platform masquerading as a USB thumbdrive.

------

## Preparedness Training and Wargaming

See also *[`Awesome Security Card Games`](https://github.com/Karneades/awesome-security-card-games)* – A curated list of security card games for tabletop exercises.

**[`^        back to top        ^`](#overview)**

* [`APTSimulator`](https://github.com/NextronSystems/APTSimulator) – Toolset to make a system look as if it was the victim of an APT attack.
* [`Atomic Red Team`](https://atomicredteam.io/) – Library of simple, automatable tests to execute for testing security controls.
* [`BadBlood`](https://www.secframe.com/badblood/) – Fills a test Windows Domain with data that enables security analysts to practice securing Active Directory.
* [`Caldera`](https://caldera.mitre.org/) – Scalable, automated, and extensible adversary emulation platform developed by MITRE.
* [`Drool`](https://www.dns-oarc.net/tools/drool) – Replay DNS traffic from packet capture files and send it to a specified server.
* [`DumpsterFire`](https://github.com/TryCatchHCF/DumpsterFire) – Tool for building repeatable, time-delayed, distributed security events for Blue Team drills.
* [`Infection Monkey`](https://www.guardicore.com/infectionmonkey/) – Open-source breach and attack simulation (BAS) platform.
* [`Metta`](https://github.com/uber-common/metta) – Automated information security preparedness tool to do adversarial simulation.
* [`Network Flight Simulator (flightsim)`](https://github.com/alphasoc/flightsim) – Utility to generate malicious network traffic and help security teams evaluate security controls.
* [`RedHunt OS`](https://github.com/redhuntlabs/RedHunt-OS) – Ubuntu-based OVA preconfigured with several threat emulation tools.
* [`Stratus Red Team`](https://stratus-red-team.cloud/) – Emulate offensive attack techniques against a cloud environment.

------

## Reverse Engineering

**[`^        back to top        ^`](#overview)**

* [`angr`](https://angr.io/) – Platform-agnostic binary analysis framework.
* [`Binary Ninja`](https://binary.ninja/) – Interactive decompiler, disassembler, debugger, and binary analysis platform with an extensible intermediate language API.
* [`binwalk`](https://github.com/devttys0/binwalk) – Fast, easy to use tool for analyzing, reverse engineering, and extracting firmware images.
* [`boxxy`](https://github.com/kpcyrd/boxxy-rs) – Linkable sandbox explorer.
* [`Capstone`](http://www.capstone-engine.org/) – Lightweight multi-platform, multi-architecture disassembly framework.
* [`Cutter`](https://cutter.re/) – Free and open-source reverse engineering platform powered by Rizin with an integrated decompiler.
* [`Detect It Easy(DiE)`](https://github.com/horsicq/Detect-It-Easy) – Program for determining types of files for Windows, Linux and MacOS.
* [`dnSpyEx`](https://github.com/dnSpyEx/dnSpy) – Actively maintained debugger and .NET assembly editor for reverse engineering .NET applications.
* [`Evan's Debugger`](http://www.codef00.com/projects#debugger) – OllyDbg-like debugger for GNU/Linux.
* [`Frida`](https://www.frida.re/) – Dynamic instrumentation toolkit for developers, reverse-engineers, and security researchers.
* [`Fridax`](https://github.com/NorthwaveNL/fridax) – Read variables and intercept/hook functions in Xamarin/Mono JIT and AOT compiled iOS/Android applications.
* [`Ghidra`](https://www.ghidra-sre.org/) – Suite of free software reverse engineering tools developed by NSA's Research Directorate originally exposed in WikiLeaks's "Vault 7" publication and now maintained as open source software.
* [`Immunity Debugger`](https://immunityinc.com/products/debugger/) – Powerful way to write exploits and analyze malware.
* [`Interactive Disassembler (IDA Pro)`](https://www.hex-rays.com/products/ida/) – Proprietary multi-processor disassembler and debugger for Windows, GNU/Linux, or macOS; also has a free version, [`IDA Free`](https://www.hex-rays.com/products/ida/support/download_freeware.shtml).
* [`Medusa`](https://github.com/wisk/medusa) – Open source, cross-platform interactive disassembler.
* [`OllyDbg`](http://www.ollydbg.de/) – x86 debugger for Windows binaries that emphasizes binary code analysis.
* [`plasma`](https://github.com/joelpx/plasma) – Interactive disassembler for x86/ARM/MIPS. Generates indented pseudo-code with colored syntax code.
* [`pwndbg`](https://github.com/pwndbg/pwndbg) – GDB plug-in that eases debugging with GDB, with a focus on features needed by low-level software developers, hardware hackers, reverse-engineers, and exploit developers.
* [`PyREBox`](https://github.com/Cisco-Talos/pyrebox) – Python scriptable Reverse Engineering sandbox by Cisco-Talos.
* [`Radare2`](https://rada.re/n/) – Open source, crossplatform reverse engineering framework.
* [`rVMI`](https://github.com/fireeye/rVMI) – Debugger on steroids; inspect userspace processes, kernel drivers, and preboot environments in a single tool.
* [`UEFITool`](https://github.com/LongSoft/UEFITool) – UEFI firmware image viewer and editor.
* [`Voltron`](https://github.com/snare/voltron) – Extensible debugger UI toolkit written in Python.
* [`WDK/WinDbg`](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/) – Windows Driver Kit and WinDbg.
* [`x64dbg`](https://x64dbg.com/) – Open source x64/x32 debugger for windows.

------

## Samba Enumerating

**[`^        back to top        ^`](#overview)**

* [`enum4linux-ng`](https://github.com/cddmp/enum4linux-ng) – Checking public resources for specified ranges on the local network.
* [`MANSPIDER`](https://github.com/blacklanternsecurity/MANSPIDER) – Spider entire networks for juicy files sitting on SMB shares. Search filenames or file content – regex supported.
* [`smbclient-ng`](https://github.com/p0dalirius/smbclient-ng) – A fast and user friendly way to interact with SMB shares.
* [`smbmap`](https://github.com/ShawnDEvans/smbmap) – Checking public resources for specified ranges on the local network.
* [`SMBSR`](https://github.com/oldboy21/SMBSR) – Lookup for interesting stuff in SMB shares.

------

## Sharing

**[`^        back to top        ^`](#overview)**

* [`cryptgeon`](https://github.com/cupcakearmy/cryptgeon) – A secure, open source note / file sharing service inspired by PrivNote written in rust & svelte.
* [`GlobaLeaks`](https://www.globaleaks.org/) – Free, open source software enabling anyone to easily set up and maintain a secure whistleblowing platform.
* [`GPG Sync`](https://github.com/firstlookmedia/gpgsync) – Centralize and automate OpenPGP public key distribution, revocation, and updates amongst all members of an organization.
* [`SecureDrop`](https://securedrop.org/) – Open source whistleblower submission system that media organizations and NGOs can install to securely accept documents.
* [`Yopass`](https://github.com/jhaals/yopass) – Secure sharing of secrets, passwords and files.

------

## Social Engineering

See also *[`awesome-social-engineering`](https://github.com/v2-dev/awesome-social-engineering)*.

**[`^        back to top        ^`](#overview)**

* [`Beelogger`](https://github.com/4w4k3/BeeLogger) – Tool for generating keylooger.
* [`Catphish`](https://github.com/ring0lab/catphish) – Tool for phishing and corporate espionage written in Ruby.
* [`CertSpotter`](https://github.com/SSLMate/certspotter) – Certificate Transparency log monitor that alerts you when a SSL/TLS certificate is issued for your domains.
* [`Evilginx2`](https://github.com/kgretzky/evilginx2) – Standalone Machine-in-the-Middle (MitM) reverse proxy attack framework for setting up phishing pages capable of defeating most forms of 2FA security schemes.
* [`fake-telegram-chat-generator`](https://fakedetail.com/fake-telegram-chat-generator) – Generate your very own fake Telegram Messanger Chat.
* [`fakeinfo`](https://fakeinfo.net/) – Generate Fake Info.
* [`FiercePhish`](https://github.com/Raikia/FiercePhish) – Full-fledged phishing framework to manage all phishing engagements.
* [`Gophish`](https://getgophish.com) – Open-source phishing framework.
* [`King Phisher`](https://github.com/securestate/king-phisher) – Phishing campaign toolkit used for creating and managing multiple simultaneous phishing attacks with custom email and server content.
* [`mailspoof`](https://github.com/serain/mailspoof) – Scans SPF and DMARC records for issues that could allow email spoofing.
* [`Modlishka`](https://github.com/drk1wi/Modlishka) – Flexible and powerful reverse proxy with real-time two-factor authentication.
* [`NotifySecurity`](https://github.com/certsocietegenerale/NotifySecurity) – Outlook add-in used to help users report suspicious e-mails.
* [`phishery`](https://github.com/ryhanson/phishery) – TLS/SSL enabled Basic Auth credential harvester.
* [`Phishing Intelligence Engine (PIE)`](https://github.com/LogRhythm-Labs/PIE) – Framework that assists with the detection and response to phishing attacks.
* [`phishing_catcher`](https://github.com/x0rz/phishing_catcher) – Script to watch for issuances of suspicious TLS certificates by domain name.
* [`ReelPhish`](https://github.com/fireeye/ReelPhish) – Real-time two-factor phishing tool.
* [`Social Engineer Toolkit (SET)`](https://github.com/trustedsec/social-engineer-toolkit) – Open source pentesting framework designed for social engineering featuring a number of custom attack vectors to make believable attacks quickly.
* [`Social Engineering Framework`](http://www.social-engineer.org/framework/general-discussion/) – Information resource for social engineers.
* [`SocialFish`](https://github.com/UndeadSec/SocialFish) – Social media phishing framework that can run on an Android phone or in a Docker container.
* [`Swordphish`](https://github.com/certsocietegenerale/swordphish-awareness) – Platform allowing to create and manage fake phishing campaigns.
* [`wifiphisher`](https://github.com/sophron/wifiphisher) – Automated phishing attacks against WiFi networks.
* [`zeoob`](https://zeoob.com/) – Create Fake Instagram, Twitter & Facebook Posts.

------

## Static Analyzers

See also *[`Awesome Static Analysis`](https://github.com/analysis-tools-dev/static-analysis)* – A curated list of static analysis tools, linters and code quality checkers.

**[`^        back to top        ^`](#overview)**

* [`bandit`](https://github.com/PyCQA/bandit) – Security oriented static analyser for Python code.
* [`Brakeman`](https://github.com/presidentbeef/brakeman) – Static analysis security vulnerability scanner for Ruby on Rails applications.
* [`cppcheck`](http://cppcheck.sourceforge.net/) – Extensible C/C++ static analyzer focused on finding bugs.
* [`cwe_checker`](https://github.com/fkie-cad/cwe_checker) – Suite of tools built atop the Binary Analysis Platform (BAP) to heuristically detect CWEs in compiled binaries and firmware.
* [`Pixee`](https://pixee.ai) – Pixeebot finds security and code quality issues in your code and creates merge-ready pull requests with recommended fixes.
* [`Progpilot`](https://github.com/designsecurity/progpilot) – Static security analysis tool for PHP code.
* [`RegEx-DoS`](https://github.com/jagracey/RegEx-DoS) – Analyzes source code for Regular Expressions susceptible to Denial of Service attacks.
* [`Semgrep`](https://github.com/semgrep/semgrep) – Lightweight multi-language static analysis engine for finding bugs, security vulnerabilities, and enforcing code guardrails.
* [`sobelow`](https://github.com/nccgroup/sobelow) – Security-focused static analysis for the Phoenix Framework.
* [`SpotBugs`](https://spotbugs.github.io/) – Successor to FindBugs performing static bytecode analysis to look for bugs and security flaws in Java code.

------

## Steganography Tools

**[`^        back to top        ^`](#overview)**

* [`Cloakify`](https://github.com/TryCatchHCF/Cloakify) – Textual steganography toolkit that converts any filetype into lists of everyday strings.
* [`StegCracker`](https://github.com/Paradoxis/StegCracker) – Steganography brute-force utility to uncover hidden data inside files.
* [`StegOnline`](https://stegonline.georgeom.net/) – Web-based, enhanced, and open-source port of StegSolve.

------

## Threat Hunting

See also *[`Awesome Threat Detection and Hunting`](https://github.com/0x4D31/awesome-threat-detection)* – A curated list of awesome threat detection and hunting resources.

See also *[`Awesome Malware Persistence`](https://github.com/Karneades/awesome-malware-persistence)* – A curated list of awesome malware persistence tools and resources.

**[`^        back to top        ^`](#overview)**

* [`CimSweep`](https://github.com/PowerShellMafia/CimSweep) – Suite of CIM/WMI-based tools enabling remote incident response and hunting operations.
* [`DeepBlueCLI`](https://github.com/sans-blue-team/DeepBlueCLI) – PowerShell module for hunt teaming via Windows Event logs.
* [`Hunting ELK (HELK)`](https://github.com/Cyb3rWard0g/HELK) – All-in-one Free Software threat hunting stack.
* [`Logging Made Easy (LME)`](https://www.cisa.gov/resources-tools/services/logging-made-easy) – Free and open logging and protective monitoring solution.
* [`PowerForensics`](https://github.com/Invoke-IR/PowerForensics) – PowerShell-based platform to perform live hard disk forensic analysis.
* [`PSHunt`](https://github.com/Infocyte/PSHunt) – PowerShell module designed to scan remote endpoints for indicators of compromise.
* [`PSRecon`](https://github.com/gfoss/PSRecon) – PSHunt-like tool for analyzing remote Windows systems.
* [`rastrea2r`](https://github.com/rastrea2r/rastrea2r) – Multi-platform tool for triaging suspected IOCs on many endpoints simultaneously.
* [`Redline`](https://www.fireeye.com/services/freeware/redline.html) – Freeware endpoint auditing and analysis tool offered by FireEye.

------

## Threat Intelligence

See also *[`Awesome Annual Security Reports`](https://github.com/jacobdjwilson/awesome-annual-security-reports)* – A curated list of annual security reports from various organizations.

See also *[`Awesome Threat Intelligence`](https://github.com/hslatman/awesome-threat-intelligence)* – A curated list of threat intelligence resources.

See also *[`Awesome Threat Modeling`](https://github.com/redshiftzero/awesome-threat-modeling)* – A curated list of Threat Modeling resources.

**[`^        back to top        ^`](#overview)**

* [`abuse.ch`](https://www.abuse.ch/) – ZeuS Tracker / SpyEye Tracker / Palevo Tracker / Feodo Tracker tracks Command&Control servers (hosts) around the world and provides you a domain- and an IP-blocklist.
* [`AlienVault Open Threat Exchange`](http://www.alienvault.com/open-threat-exchange/dashboard) – AlienVault Open Threat Exchange (OTX), to help you secure your networks from data loss, service disruption and system compromise caused by malicious IP addresses.
* [`AttackerKB`](https://attackerkb.com/) – Free crowdsourced vulnerability assessment platform to combat vulnerability fatigue.
* [`AutoShun`](https://www.autoshun.org/) – AutoShun is a Snort plugin that allows you to send your Snort IDS logs to a centralized server that will correlate attacks from your sensor logs with other snort sensors, honeypots, and mail filters from around the world.
* [`CIFv2`](https://github.com/csirtgadgets/massive-octo-spice) – CIF is a cyber threat intelligence management system. CIF allows you to combine known malicious threat information from many sources and use that information for identification (incident response), detection (IDS) and mitigation (null route).
* [`Cyberowl`](https://github.com/karimhabush/cyberowl) – A daily updated summary of the most frequent types of security incidents currently being reported from different sources.
* [`Cyware Threat Intelligence Feeds`](https://cyware.com/community/ctix-feeds) – Cyware's Threat Intelligence feeds brings to you the valuable threat data from a wide range of open and trusted sources to deliver a consolidated stream of valuable and actionable threat intelligence. Our threat intel feeds are fully compatible with STIX 1.x and 2.0, giving you the latest information on malicious malware hashes, IPs and domains uncovered across the globe in real-time.
* [`DATA`](https://github.com/hadojae/DATA) – Credential phish analysis and automation tool.
* [`Emerging Threats – Open Source`](http://doc.emergingthreats.net/bin/view/Main/EmergingFAQ) – Emerging Threats began 10 years ago as an open source community for collecting Suricata and SNORT® rules, firewall rules, and other IDS rulesets. The open source community still plays an active role in Internet security, with more than 200,000 active users downloading the ruleset daily. The ETOpen Ruleset is open to any user or organization, as long as you follow some basic guidelines. Our ETOpen Ruleset is available for download any time.
* [`ESET's Malware IoCs`](https://github.com/eset/malware-ioc) – Indicators of Compromises derived from ESET's investigations.
* [`ExtSentry`](https://extsentry.github.io/) – Threat intelligence feed for browser extensions.
* [`FireEye OpenIOCs`](https://github.com/fireeye/iocs) – FireEye Publicly Shared Indicators of Compromise (IOCs)
* [`FireEye's Red Team Tool Countermeasures`](https://github.com/fireeye/red_team_tool_countermeasures) – Collection of Snort and YARA rules to detect attacks.
* [`FireEye's Sunburst Countermeasures`](https://github.com/fireeye/sunburst_countermeasures) – Collection of IoC for detecting backdoored SolarWinds Orion NMS activities.
* [`Forager`](https://github.com/opensourcesec/Forager) – Multi-threaded threat intelligence gathering built with Python3.
* [`GRASSMARLIN`](https://github.com/nsacyber/GRASSMARLIN) – Provides IP network situational awareness of ICS/SCADA.
* [`HASSH`](https://github.com/salesforce/hassh) – Network fingerprinting standard to identify specific SSH implementations.
* [`IntelMQ`](https://github.com/certtools/intelmq/) – IntelMQ is a solution for CERTs for collecting and processing security feeds, pastebins, tweets using a message queue protocol. It's a community driven initiative called IHAP (Incident Handling Automation Project) which was conceptually designed by European CERTs during several InfoSec events. Its main goal is to give to incident responders an easy way to collect & process threat intelligence thus improving the incident handling processes of CERTs. [ENSIA Homepage](https://www.enisa.europa.eu/activities/cert/support/incident-handling-automation).
* [`Internet Storm Center`](https://www.dshield.org/reports.html) – The ISC was created in 2001 following the successful detection, analysis, and widespread warning of the Li0n worm. Today, the ISC provides a free analysis and warning service to thousands of Internet users and organizations, and is actively working with Internet Service Providers to fight back against the most malicious attackers.
* [`JA3`](https://ja3er.com/) – Extracts SSL/TLS handshake settings for fingerprinting TLS implementations.
* [`leakedin.com`](http://www.leakedin.com/) – The primary purpose of leakedin.com is to make visitors aware about the risks of loosing data. This blog just compiles samples of data lost or disclosed on sites like pastebin.com.
* [`MISP – Open Source Threat Intelligence Platform`](https://www.misp-project.org/) – MISP threat sharing platform is a free and open source software helping information sharing of threat intelligence including cyber security indicators. A threat intelligence platform for gathering, sharing, storing and correlating Indicators of Compromise of targeted attacks, threat intelligence, financial fraud information, vulnerability information or even counter-terrorism information. The MISP project includes software, common libraries ([taxonomies](https://www.misp-project.org/taxonomies.html), [threat-actors and various malware](https://www.misp-project.org/galaxy.html)), an extensive data model to share new information using [objects](https://www.misp-project.org/objects.html) and default [feeds](https://www.misp-project.org/feeds/).
* [`MLSec Combine`](https://github.com/mlsecproject/combine) – Gather and combine multiple threat intelligence feed sources into one format.
* [`OpenVAS NVT Feed`](https://www.openvas.org/openvas-nvt-feed.html) – The public feed of Network Vulnerability Tests (NVTs). It contains more than 35,000 NVTs (as of April 2014), growing on a daily basis. This feed is configured as the default for OpenVAS.
* [`PhishStats`](https://phishstats.info/) – Phishing Statistics with search for IP, domain and website title.
* [`PhishTank`](http://www.phishtank.com/) – PhishTank is a collaborative clearing house for data and information about phishing on the Internet. Also, PhishTank provides an open API for developers and researchers to integrate anti-phishing data into their applications at no charge.
* [`Project Honey Pot`](http://www.projecthoneypot.org/) – Project Honey Pot is the first and only distributed system for identifying spammers and the spambots they use to scrape addresses from your website. Using the Project Honey Pot system you can install addresses that are custom-tagged to the time and IP address of a visitor to your site. If one of these addresses begins receiving email we not only can tell that the messages are spam, but also the exact moment when the address was harvested and the IP address that gathered it.
* [`python-dshield`](https://github.com/rshipp/python-dshield) – Pythonic interface to the Internet Storm Center/DShield API.
* [`python-stix2`](https://github.com/oasis-open/cti-python-stix2) – Python APIs for serializing and de-serializing Structured Threat Information eXpression (STIX) JSON content.
* [`SBL / XBL / PBL / DBL / DROP / ROKSO`](http://www.spamhaus.org/) – The Spamhaus Project is an international nonprofit organization whose mission is to track the Internet's spam operations and sources, to provide dependable realtime anti-spam protection for Internet networks, to work with Law Enforcement Agencies to identify and pursue spam and malware gangs worldwide, and to lobby governments for effective anti-spam legislation.
* [`Scanify`](https://scanify.to/) – Checks a link, file, QR code or IP address for phishing and malware. One free scan a day without an account.
* [`ScanMalware`](https://scanmalware.com/) – Free AI scanner that opens a URL in isolated analysis environments and checks it for phishing and malware. Past public scans can be searched by domain, IP, ASN, JARM or favicon hash, and suspicious pages can carry an AI verdict that names the scam type.
* [`Sigma`](https://github.com/SigmaHQ/sigma) – Generic and open signature format for SIEM systems enabling vendor-agnostic detection rules.
* [`Threat Bus`](https://github.com/tenzir/threatbus) – Threat intelligence dissemination layer to connect security tools.
* [`Threat Jammer`](https://threatjammer.com) – REST API service that allows developers, security engineers, and other IT professionals to access curated threat intelligence data from a variety of sources.
* [`ThreatIngestor`](https://github.com/InQuest/ThreatIngestor) – Extendable tool to extract and aggregate IOCs from threat feeds.
* [`Tor Bulk Exit List`](https://metrics.torproject.org/collector.html) – CollecTor, your friendly data-collecting service in the Tor network. CollecTor fetches data from various nodes and services in the public Tor network and makes it available to the world. If you're doing research on the Tor network, or if you're developing an application that uses Tor network data, this is your place to start. [TOR Node List](https://www.dan.me.uk/tornodes) / [DNS Blacklists](https://www.dan.me.uk/dnsbl) / [Tor Node List](http://torstatus.blutmagie.de/).
* [`Unfetter`](https://nsacyber.github.io/unfetter/) – Identifies defensive gaps in security posture by leveraging Mitre's ATT&CK framework.
* [`Viper`](https://github.com/viper-framework/viper) – Binary analysis and management framework enabling easy organization of malware.
* [`virustotal`](https://www.virustotal.com/) – VirusTotal, a subsidiary of Google, is a free online service that analyzes files and URLs enabling the identification of viruses, worms, trojans and other kinds of malicious content detected by antivirus engines and website scanners. At the same time, it may be used as a means to detect false positives, i.e. innocuous resources detected as malicious by one or more scanners.
* [`Whatoblock`](https://whatoblock.com/) – Threat intelligence from a global honeypot network, showing IPs seen scanning the internet, botnet attack chains, proxies and Tor exit nodes, with the captured payload for each record.
* [`YARA Rules`](https://github.com/Yara-Rules/rules) – Project compiling different Yara signatures.

------

## Vulnerability Databases

**[`^        back to top        ^`](#overview)**

* [`China National Vulnerability Database (CNNVD)`](http://www.cnnvd.org.cn/) – Chinese government-run vulnerability database analoguous to the United States's CVE database hosted by Mitre Corporation.
* [`Common Vulnerabilities and Exposures (CVE)`](https://cve.mitre.org/) – Dictionary of common names (i.e., CVE Identifiers) for publicly known security vulnerabilities.
* [`CXSecurity`](https://cxsecurity.com/) – Archive of published CVE and Bugtraq software vulnerabilities cross-referenced with a Google dork database for discovering the listed vulnerability.
* [`Exploit-DB`](https://www.exploit-db.com/) – Non-profit project hosting exploits for software vulnerabilities, provided as a public service by Offensive Security.
* [`Full-Disclosure`](http://seclists.org/fulldisclosure/) – Public, vendor-neutral forum for detailed discussion of vulnerabilities, often publishes details before many other sources.
* [`GitHub Advisories`](https://github.com/advisories/) – Public vulnerability advisories published by or affecting codebases hosted by GitHub, including open source projects.
* [`HPI-VDB`](https://hpi-vdb.de/) – Aggregator of cross-referenced software vulnerabilities offering free-of-charge API access, provided by the Hasso-Plattner Institute, Potsdam.
* [`Inj3ct0r`](https://www.0day.today/) – Exploit marketplace and vulnerability information aggregator. ([`Onion service`](http://mvfjfugdwgc5uwho.onion/).)
* [`Microsoft Security Advisories and Bulletins`](https://msrc.microsoft.com/update-guide) – Archive and announcements of security advisories impacting Microsoft software, published by the Microsoft Security Response Center (MSRC).
* [`Mozilla Foundation Security Advisories`](https://www.mozilla.org/security/advisories/) – Archive of security advisories impacting Mozilla software, including the Firefox Web Browser.
* [`National Vulnerability Database (NVD)`](https://nvd.nist.gov/) – United States government's National Vulnerability Database provides additional meta-data (CPE, CVSS scoring) of the standard CVE List along with a fine-grained search engine.
* [`Open Source Vulnerabilities (OSV)`](https://osv.dev/) – Database of vulnerabilities affecting open source software, queryable by project, Git commit, or version.
* [`Packet Storm`](https://packetstormsecurity.com/files/) – Compendium of exploits, advisories, tools, and other security-related resources aggregated from across the industry.
* [`Rapid7`](https://www.rapid7.com/db/) – Vulnerability & Exploit Database.
* [`SecuriTeam`](http://www.securiteam.com/) – Independent source of software vulnerability information.
* [`Snyk Vulnerability DB`](https://snyk.io/vuln/) – Detailed information and remediation guidance for vulnerabilities known by Snyk.
* [`Sploitus`](https://sploitus.com/) – Convenient central place for identifying the newest exploits and finding attacks that exploit known vulnerabilities.
* [`US-CERT Vulnerability Notes Database`](https://www.kb.cert.org/vuls/) – Summaries, technical details, remediation information, and lists of vendors affected by software vulnerabilities, aggregated by the United States Computer Emergency Response Team (US-CERT).
* [`VulDB`](https://vuldb.com) – Independent vulnerability database with user community, exploit details, and additional meta data (e.g. CPE, CVSS, CWE)
* [`Vulert`](https://vulert.com/vuln-db) – Vulert's vulnerability database lists recent security issues found in open-source packages for languages like PHP, Java, Python, Node.js, and others.
* [`Vulmon`](https://vulmon.com/) – Vulnerability search engine with vulnerability intelligence features that conducts full text searches in its database.
* [`Vulnerability Lab`](https://www.vulnerability-lab.com/) – Open forum for security advisories organized by category of exploit target.
* [`Vulners`](https://vulners.com/) – Security database of software vulnerabilities.
* [`Zero Day Initiative`](http://zerodayinitiative.com/advisories/published/) – Bug bounty program with publicly accessible archive of published security advisories, operated by TippingPoint.

------

## Web

See also *[`Awesome Web Hacking`](https://github.com/infoslack/awesome-web-hacking)* – This list is for anyone wishing to learn about web application security but do not have a starting point.

**[`^        back to top        ^`](#overview)**

* [`OWASP Web Security Testing Guide (WSTG)`](https://owasp.org/www-project-web-security-testing-guide/) – Comprehensive open-source guide to testing the security of web applications and web services.
* [`Portswigger`](https://portswigger.net) – PortSwigger offers tools for web application security, testing & scanning. Choose from a wide range of security tools & identify the very latest vulnerabilities.

### Web Accessible Source Code Ripping Tools

**[`^        back to top        ^`](#overview)**

* [`DVCS Ripper`](https://github.com/kost/dvcs-ripper) – Rip web accessible (distributed) version control systems: SVN/GIT/HG/BZR.
* [`git-dumper`](https://github.com/arthaud/git-dumper) – Tool to dump a git repository from a website.
* [`git-scanner`](https://github.com/HightechSec/git-scanner) – Tool for bug hunting or pentesting websites that have open `.git` repositories available in public.
* [`GitTools`](https://github.com/internetwache/GitTools) – Automatically find and download Web-accessible `.git` repositories.

### Web Application Firewall

**[`^        back to top        ^`](#overview)**

* [`Curiefense`](https://github.com/curiefense/curiefense) – Curiefense adds a broad set of automated web security tools, including a WAF to Envoy Proxy.
* [`ironbee`](https://github.com/ironbee/ironbee) – IronBee is an open source project to build a universal web application security sensor. IronBee as a framework for developing a system for securing web applications – a framework for building a web application firewall (WAF).
* [`ModSecurity`](https://github.com/owasp-modsecurity/ModSecurity) – ModSecurity is a toolkit for real-time web application monitoring, logging, and access control.
* [`NAXSI`](https://github.com/nbs-system/naxsi) – NAXSI is an open-source, high performance, low rules maintenance WAF for NGINX, NAXSI means Nginx Anti Xss & Sql Injection.
* [`sql_firewall`](https://github.com/uptimejp/sql_firewall) – SQL Firewall Extension for PostgreSQL.

### Web Exploitation

**[`^        back to top        ^`](#overview)**

* [`Arjun`](https://github.com/s0md3v/Arjun) – HTTP parameter discovery suite for finding hidden GET, POST, JSON, and XML parameters in web applications.
* [`autochrome`](https://www.nccgroup.trust/us/about-us/newsroom-and-events/blog/2017/march/autochrome/) – Chrome browser profile preconfigured with appropriate settings needed for web application testing.
* [`badtouch`](https://github.com/kpcyrd/badtouch) – Scriptable network authentication cracker.
* [`corschecker`](https://github.com/Miladkhoshdel/corschecker) – Java Script for performing CORS security test.
* [`Dalfox`](https://github.com/hahwul/dalfox) – Fast, parameter-analysis and XSS scanning tool written in Go for bug bounty and web pentesting.
* [`FuzzDB`](https://github.com/fuzzdb-project/fuzzdb) – Dictionary of attack patterns and primitives for black-box application fault injection and resource discovery.
* [`gobuster`](https://github.com/OJ/gobuster) – Lean multipurpose brute force search/fuzzing tool for Web (and DNS) reconnaissance.
* [`h2t`](https://github.com/gildasio/h2t) – HTTP Hardening Tool for scans a website and suggests security headers to apply.
* [`Interactsh`](https://github.com/projectdiscovery/interactsh) – Out-of-band interaction gathering server and client library for detecting blind SSRF, XXE, SQLi, and RCE vulnerabilities.
* [`jwt_tool`](https://github.com/ticarpi/jwt_tool) – Toolkit for validating, forging, scanning, and tampering with JSON Web Tokens (JWTs).
* [`Offensive Web Testing Framework (OWTF)`](https://owasp.org/www-project-owtf/) – Python-based framework for pentesting Web applications based on the OWASP Testing Guide.
* [`Parth`](https://github.com/s0md3v/Parth) – Heuristic Vulnerable Parameter Scanner.
* [`PayloadsAllTheThings`](https://github.com/swisskyrepo/PayloadsAllTheThings) – A list of useful payloads and bypass for Web Application Security and Pentest/CTF.
* [`Raccoon`](https://github.com/evyatarmeged/Raccoon) – High performance offensive security tool for reconnaissance and vulnerability scanning.
* [`sslstrip`](https://www.thoughtcrime.org/software/sslstrip/) – Demonstration of the HTTPS stripping attacks.
* [`sslstrip2`](https://github.com/LeonardoNve/sslstrip2) – SSLStrip version to defeat HSTS.
* [`WPSploit`](https://github.com/espreto/wpsploit) – Exploit WordPress-powered websites with Metasploit.

### Web File Inclusion Tools

**[`^        back to top        ^`](#overview)**

* [`fimap`](https://github.com/kurobeats/fimap) – Find, prepare, audit, exploit and even Google automatically for LFI/RFI bugs.
* [`Kadimus`](https://github.com/P0cL4bs/Kadimus) – LFI scan and exploit tool.
* [`LFISuite`](https://github.com/D35m0nd142/LFISuite) – Automatic LFI scanner and exploiter.
* [`liffy`](https://github.com/hvqzao/liffy) – LFI exploitation tool.

### Web Injection Tools

**[`^        back to top        ^`](#overview)**

* [`Commix`](https://github.com/commixproject/commix) – Automated all-in-one operating system command injection and exploitation tool.
* [`NoSQLmap`](https://github.com/codingo/NoSQLMap) – Automatic NoSQL injection and database takeover tool.
* [`sqlmap`](https://sqlmap.org/) – sqlmap is an open source penetration testing tool that automates the process of detecting and exploiting SQL injection flaws and taking over of database servers. It comes with a powerful detection engine, many niche features for the ultimate penetration tester and a broad range of switches lasting from database fingerprinting, over data fetching from the database, to accessing the underlying file system and executing commands on the operating system via out-of-band connections.
* [`SQLmate`](https://github.com/UltimateHackers/sqlmate) – Friend of `sqlmap` that identifies SQLi vulnerabilities based on a given dork and (optional) website.
* [`tplmap`](https://github.com/epinna/tplmap) – Automatic server-side template injection and Web server takeover tool.

### Web Path Discovery / Bruteforcing Tools

**[`^        back to top        ^`](#overview)**

* [`dirhunt`](https://github.com/Nekmo/dirhunt) – Find web directories without bruteforce.
* [`dirsearch`](https://github.com/maurosoria/dirsearch) – Web path scanner.
* [`DotDotPwn`](https://dotdotpwn.blogspot.com/) – Directory traversal fuzzer.
* [`feroxbuster`](https://github.com/epi052/feroxbuster) – Fast, simple, recursive content discovery tool written in Rust.
* [`ffuf`](https://github.com/ffuf/ffuf) – Fast web fuzzer written in Go used for directory discovery, virtual host enumeration, and GET/POST parameter fuzzing.
* [`GooFuzz`](https://github.com/m3n0sd0n4ld/GooFuzz) – Tool to perform fuzzing with an OSINT approach, managing to enumerate directories, files, subdomains or parameters without leaving evidence on the target's server and by means of advanced Google searches (Google Dorking).
* [`Kiterunner`](https://github.com/assetnote/kiterunner) – Contextual content and API route discovery tool built for modern REST and Swagger/OpenAPI endpoints.
* [`lulzbuster`](https://github.com/noptrix/lulzbuster) – Search files and folders on web-sites.
* [`recursebuster`](https://github.com/c-sto/recursebuster) – Content discovery tool to perform directory and file bruteforcing.

### Web Proxies Intercepting

See also *[`Proxies and Machine-in-the-Middle (MITM) Tools`](#proxies-and-machine-in-the-middle-mitm-tools)*.

**[`^        back to top        ^`](#overview)**

* [`Burp Suite`](https://portswigger.net/burp/) – Integrated platform for performing security testing of web applications.
* [`Caido`](https://caido.io/) – Lightweight cross-platform web security auditing toolkit and HTTP/WebSocket intercepting proxy built in Rust.
* [`Fiddler`](https://www.telerik.com/fiddler) – Free cross-platform web debugging proxy with user-friendly companion tools.
* [`mitmproxy`](https://mitmproxy.org/) – Interactive TLS-capable intercepting HTTP proxy for penetration testers and software developers.
* [`OWASP Zed Attack Proxy (ZAP)`](https://www.zaproxy.org/) – Feature-rich, scriptable HTTP intercepting proxy and fuzzer for penetration testing web applications.

### Web Reconnaissance Tools

**[`^        back to top        ^`](#overview)**

* [`alterx`](https://github.com/projectdiscovery/alterx) – Fast and customizable subdomain wordlist generator using DSL-based permutation patterns.
* [`gau`](https://github.com/lc/gau) – Fetches known URLs from AlienVault's Open Threat Exchange, the Wayback Machine, Common Crawl, and URLScan for any given domain.
* [`reNgine`](https://github.com/yogeshojha/rengine) – An automated reconnaissance framework for web applications with a focus on highly configurable streamlined recon process via Engines, recon data correlation and organization, continuous monitoring, backed by a database, and simple yet intuitive User Interface.
* [`tlsx`](https://github.com/projectdiscovery/tlsx) – Fast and configurable TLS grabber focused on TLS certificate inspection, cipher probing, and SAN extraction.
* [`uncover`](https://github.com/projectdiscovery/uncover) – Wrapper written in Go to quickly discover exposed hosts on the Internet using multiple search engines (Shodan, Censys, FOFA, Quake).
* [`waybackurls`](https://github.com/tomnomnom/waybackurls) – Fetch all the URLs that the Wayback Machine knows about for a target domain.

### Web Shells / C2 Frameworks

**[`^        back to top        ^`](#overview)**

* [`AdaptixC2`](https://github.com/Adaptix-Framework/AdaptixC2) – Extensible post-exploitation and adversarial emulation Command and Control framework made for penetration testers.
* [`Browser Exploitation Framework (BeEF)`](https://github.com/beefproject/beef) – Command and control server for delivering exploits to commandeered Web browsers.
* [`DAws`](https://github.com/dotcppfile/DAws) – Advanced Web shell.
* [`Havoc`](https://github.com/HavocFramework/Havoc) – Modern and malleable post-exploitation Command and Control framework created for red team operations.
* [`Merlin`](https://github.com/Ne0nd0g/merlin) – Cross-platform post-exploitation HTTP/2 Command and Control server and agent written in Golang.
* [`Mythic`](https://github.com/its-a-feature/Mythic) – Collaborative, multi-platform, Docker-based red teaming and Command and Control framework with pluggable agents and C2 profiles.
* [`PhpSploit`](https://github.com/nil0x42/phpsploit) – Full-featured C2 framework which silently persists on webserver via evil PHP oneliner.
* [`SharPyShell`](https://github.com/antonioCoco/SharPyShell) – Tiny and obfuscated ASP.NET webshell for C# web applications.
* [`Sliver`](https://github.com/BishopFox/sliver) – Open-source cross-platform adversary emulation and red team Command and Control framework supporting mTLS, WireGuard, HTTP(S), and DNS.
* [`weevely3`](https://github.com/epinna/weevely3) – Weaponized PHP-based web shell.

### Web Subdomains

**[`^        back to top        ^`](#overview)**

* [`Dome`](https://github.com/v4d1/Dome) – Subdomain enumeration tool, fast and reliable python script that makes active and/or passive scan to obtain subdomains and search for open ports.
* [`knock`](https://github.com/guelfoweb/knock) – Python3 tool designed to quickly enumerate subdomains on a target domain through dictionary attack.
* [`subbrute`](https://github.com/TheRook/subbrute) – DNS meta-query spider that enumerates DNS records, and subdomains.
* [`subDomainsBrute`](https://github.com/lijiejie/subDomainsBrute) – Fast sub domain brute tool for pentesters.
* [`subfinder`](https://github.com/projectdiscovery/subfinder) – Subdomain discovery tool that discovers valid subdomains for websites. Designed as a passive framework to be useful for bug bounties and safe for penetration testing.
* [`Sublist3r`](https://github.com/aboul3la/Sublist3r) – Fast subdomains enumeration tool for penetration testers.

### Web Vulnerability Scanners

**[`^        back to top        ^`](#overview)**

* [`ACSTIS`](https://github.com/tijme/angularjs-csti-scanner) – Automated client-side template injection (sandbox escape/bypass) detection for AngularJS.
* [`Arachni`](http://www.arachni-scanner.com/) – Scriptable framework for evaluating the security of web applications.
* [`Barrion`](https://barrion.io/ai-pentesting) – Commercial agentic pentesting for web applications and APIs, run on demand or on a schedule.
* [`Cyclops`](https://github.com/v8blink/Chromium-based-XSS-Taint-Tracking) – The Cyclops is a web browser with XSS detection feature, it is chromium-based xss detection that used to find the flows from a source to a sink.
* [`is-website-vulnerable`](https://github.com/lirantal/is-website-vulnerable) – finds publicly known security vulnerabilities in a website's frontend JavaScript libraries.
* [`JCS`](https://github.com/TheM4hd1/JCS) – Joomla Vulnerability Component Scanner with automatic database updater from exploitdb and packetstorm.
* [`joomscan`](https://github.com/OWASP/joomscan) – Joomla vulnerability scanner.
* [`katana`](https://github.com/projectdiscovery/katana) – A next-generation crawling and spidering framework.
* [`Keyscope`](https://github.com/SpectralOps/keyscope) – Keyscope is an extensible key and secret validation for checking active secrets against multiple SaaS vendors built in Rust.
* [`Lonkero`](https://bountyy.fi/) – Commercial SaaS platform for external attack surface mapping and automated vulnerability scanning.
* [`Nikto`](https://cirt.net/nikto2) – Noisy but fast black box web server and web application vulnerability scanner.
* [`recon`](https://github.com/rusty-ferris-club/recon) – a fast Rust based CLI that uses SQL to query over files, code, or malware with content classification and processing for security experts.
* [`reconFTW`](https://github.com/six2dez/reconftw) – A tool designed to perform automated recon on a target domain by running the best set of tools to perform scanning and finding out vulnerabilities.
* [`Scanmycode CE (Community Edition)`](https://github.com/marcinguy/scanmycode-ce) – Code Scanning/SAST/Static Analysis/Linting using many tools/Scanners with One Report. Currently supports: PHP, Java, Scala, Python, Ruby, Javascript, GO, Secret Scanning, Dependency Confusion, Trojan Source, Open Source and Proprietary Checks (total ca. 1000 checks)
* [`SecApps`](https://secapps.com/) – In-browser web application security testing suite.
* [`skipfish`](https://www.kali.org/tools/skipfish/) – Performant and adaptable active web application security reconnaissance tool.
* [`urlscan.io`](https://urlscan.io/) – Website scanner for suspicious and malicious URLs.
* [`w3af`](https://github.com/andresriancho/w3af) – Web application attack and audit framework.
* [`Wapiti`](http://wapiti.sourceforge.net/) – Black box web application vulnerability scanner with built-in fuzzer.
* [`WebReaver`](https://www.webreaver.com/) – Commercial, graphical web application vulnerability scanner designed for macOS.
* [`WPScan`](https://wpscan.org/) – Black box WordPress vulnerability scanner.

------

## Web Servers

**[`^        back to top        ^`](#overview)**

* [`Bunkerized-nginx`](https://github.com/bunkerity/bunkerized-nginx) – Docker image of an NginX configuration and scripts implementing many defensive techniques for Web sites.
* [`Certbot`](https://certbot.eff.org/) – Free tool to automate the issuance and renewal of TLS certificates from the LetsEncrypt Root CA.
* [`nginx playground`](https://nginx-playground.wizardzines.com/) – Paste in an nginx config, and then a server starts nginx for you and runs any curl or http command you want against that nginx server.
* [`nginxpwner`](https://github.com/stark0de/nginxpwner) – Simple tool to look for common Nginx misconfigurations and vulnerabilities.
* [`Server Side TLS`](https://wiki.mozilla.org/Security/Server_Side_TLS) – help teams with the configuration of TLS.

------

## Zero Trust

**[`^        back to top        ^`](#overview)**

* [`octelium`](https://github.com/octelium/octelium) – A next-gen FOSS self-hosted unified zero trust secure access platform that can operate as a remote access VPN, a ZTNA/BeyondCorp architecture, API/AI gateway, a PaaS, an infrastructure for MCP & A2A architectures or even as an ngrok-alternative and a homelab infrastructure.

------

## Useful Resources

### Documents / Images

**[`^        back to top        ^`](#overview)**

* [`documents`](./documents/) – Curated collection of 34+ PDF cheat sheets, pentesting checklists, privilege escalation guides, and interview handbooks.
* [`images`](./images/) – Visual library of 75+ cybersecurity mindmaps, network protocol diagrams, and hacking cheat sheets.
* [`skills`](./skills/) – Practical command-line references including the Pure Bash Bible and 284 Linux sysadmin interview questions.

### Security Awesome Lists

**[`^        back to top        ^`](#overview)**

* [`Awesome Anti Forensics`](https://github.com/remiflavien1/awesome-anti-forensic) – A collection of awesome tools used to counter forensics activities.
* [`Awesome AppSec`](https://github.com/paragonie/awesome-appsec) – Resources for learning about application security.
* [`Awesome ARM Exploitation`](https://github.com/HenryHoggard/awesome-arm-exploitation) – A curated list of ARM exploitation resources.
* [`Awesome Blue Team`](https://github.com/fabacab/awesome-cybersecurity-blueteam) – Awesome resources, tools, and other shiny things for cybersecurity blue teams.
* [`Awesome Bluetooth Security`](https://github.com/engn33r/awesome-bluetooth-security) – A curated list of Bluetooth security resources.
* [`Awesome Censys Queries`](https://github.com/thehappydinoa/awesome-censys-queries) – A collection of fascinating and bizarre Censys Search Queries.
* [`Awesome Container Security`](https://github.com/kai5263499/container-security-awesome) – A curated list of awesome resources related to container building and runtime security.
* [`Awesome Crypto Papers`](https://github.com/pFarb/awesome-crypto-papers) – A curated list of cryptography papers, articles, tutorials and howtos.
* [`Awesome CTF`](https://github.com/apsdehal/awesome-ctf) – A curated list of CTF frameworks, libraries, resources and software.
* [`Awesome Cyber Skills`](https://github.com/joe-shenouda/awesome-cyber-skills) – A curated list of hacking environments where you can train your cyber skills legally and safely.
* [`Awesome Electron.js Hacking`](https://github.com/doyensec/awesome-electronjs-hacking) – A curated list of awesome resources about Electron.js (in)security.
* [`Awesome Forensics`](https://github.com/Cugu/awesome-forensics) – Free (mostly open source) forensic analysis tools and resources.
* [`Awesome Hacking`](https://github.com/carpedm20/awesome-hacking) – A curated list of awesome Hacking tutorials, tools and resources.
* [`Awesome Honeypots`](https://github.com/paralax/awesome-honeypots) – The canonical awesome honeypot list.
* [`Awesome Incident Response`](https://github.com/meirwah/awesome-incident-response) – A curated list of resources for incident response.
* [`Awesome Industrial Control System Security`](https://github.com/mpesen/awesome-industrial-control-system-security) – A curated list of resources related to Industrial Control System (ICS) security.
* [`Awesome Infosec`](https://github.com/onlurking/awesome-infosec) – Information security resources for pentesting, forensics, and more.
* [`Awesome Linux Containers`](https://github.com/Friz-zy/awesome-linux-containers) – A curated list of awesome Linux Containers frameworks, libraries and software.
* [`Awesome Malware`](https://github.com/fabacab/awesome-malware) – Curated collection of awesome malware, botnets, and other post-exploitation tools.
* [`Awesome Malware Analysis`](https://github.com/rshipp/awesome-malware-analysis) – A curated list of awesome malware analysis tools and resources.
* [`Awesome OSINT`](https://github.com/jivoi/awesome-osint) – A curated list of amazingly awesome OSINT.
* [`Awesome PCAP Tools`](https://github.com/caesar0301/awesome-pcaptools) – A collection of tools developed by other researchers in the Computer Science area to process network traces.
* [`Awesome Pentest`](https://github.com/enaqx/awesome-pentest) – Collection of awesome penetration testing resources, tools and other shiny things.
* [`Awesome Pentest Cheat Sheets`](https://github.com/coreb1t/awesome-pentest-cheat-sheets) – Collection of the cheat sheets useful for pentesting.
* [`Awesome Personal Security`](https://github.com/Lissy93/personal-security-checklist) – A curated list of digital security and privacy tips, with links to further resources.
* [`Awesome Privacy`](https://github.com/lissy93/awesome-privacy) – A curated list of privacy-respecting software and services.
* [`Awesome Red Teaming`](https://github.com/yeyintminthuhtut/Awesome-Red-Teaming) – List of Awesome Red Teaming Resources.
* [`Awesome Security`](https://github.com/sbilly/awesome-security) – Software, libraries, documents, and other resources.
* [`Awesome Security Hardening`](https://github.com/decalage2/awesome-security-hardening) – A collection of awesome security hardening guides, best practices, checklists, benchmarks, tools and other resources.
* [`Awesome Security Newsletters`](https://github.com/TalEliyahu/awesome-security-newsletters) – A curated list of awesome newsletters to keep up to date on security news via e-mail.
* [`Awesome Security Talks & Videos`](https://github.com/PaulSec/awesome-sec-talks) – A curated list of awesome security talks, organized by year and then conference.
* [`Awesome Serverless Security`](https://github.com/puresec/awesome-serverless-security/) – Curated list of awesome serverless security resources such as (e)books, articles, whitepapers, blogs and research papers.
* [`Awesome Shell Scripting`](https://github.com/alebcay/awesome-shell) – Command line frameworks, toolkits, guides and gizmos.
* [`Awesome Shodan Search Queries`](https://github.com/jakejarvis/awesome-shodan-queries) – A collection of interesting, funny, and depressing search queries to plug into Shodan.
* [`Awesome SOAR`](https://github.com/correlatedsecurity/Awesome-SOAR) – A curated Cyber "Security Orchestration, Automation and Response (SOAR)" resources list.
* [`Awesome Social Engineering`](https://github.com/v2-dev/awesome-social-engineering) – A curated list of awesome social engineering resources.
* [`Awesome Threat Detection and Hunting`](https://github.com/0x4D31/awesome-threat-detection) – A curated list of awesome threat detection and hunting resources.
* [`Awesome Threat Modeling`](https://github.com/redshiftzero/awesome-threat-modeling) – A curated list of Threat Modeling resources.
* [`Awesome Web Hacking`](https://github.com/infoslack/awesome-web-hacking) – This list is for anyone wishing to learn about web application security.
* [`Awesome WebSocket Security`](https://github.com/PalindromeLabs/awesome-websocket-security) – A curated list of WebSocket security resources.
* [`Awesome Windows Domain Hardening`](https://github.com/PaulSec/awesome-windows-domain-hardening) – A curated list of awesome Security Hardening techniques for Windows.
* [`Awesome YARA`](https://github.com/InQuest/awesome-yara) – A curated list of awesome YARA rules, tools, and people.
* [`Security Acronyms`](https://github.com/cloudsecurelab/security-acronyms) – A curated list of security related acronyms and concepts.

### Other Lists

**[`^        back to top        ^`](#overview)**

* [`.NET Programming`](https://github.com/quozd/awesome-dotnet) – Software framework for Microsoft Windows platform development.
* [`Awesome Analytics`](https://github.com/0xnr/awesome-analytics) – Curated list of analytics frameworks, platforms, and data analysis software.
* [`Awesome Cyber Security Heaven`](https://github.com/RanaKhan77/awesome-cyber-security-heaven) – A large curated collection of free cyber security resources across pentest, OSINT, threat intel, DFIR, DevSecOps and AI/LLM security.
* [`Awesome Self-Hosted`](https://github.com/awesome-selfhosted/awesome-selfhosted) – List of free software network services and web applications that can be hosted on your own servers.
* [`Awesome Sysadmin`](https://github.com/awesome-foss/awesome-sysadmin) – Curated list of awesome open-source system administration resources and tools.
* [`awesome-awesomeness`](https://github.com/bayandin/awesome-awesomeness) – awesome-* or *-awesome lists.
* [`Azure Security`](https://www.manning.com/books/azure-security-2) – A practical guide to the native security services of Microsoft Azure.
* [`C/C++ Programming`](https://github.com/fffaraz/awesome-cpp) – One of the main language for open source security tools.
* [`DevOps Exercises`](https://github.com/bregman-arie/devops-exercises) – Linux, AWS, SRE, Docker, Kubernetes, Terraform, and security interview questions and practical exercises.
* [`DevOps Roadmap`](https://github.com/milanm/DevOps-Roadmap) – Step-by-step DevOps engineer learning roadmap with curated free resources.
* [`InfoSec & Hacking challenges`](https://github.com/AnarchoTechNYC/meta/wiki/InfoSec#hacking-challenges) – Comprehensive directory of CTFs, wargames, hacking challenge websites, pentest practice lab exercises, and more.
* [`Infosec / Hacking videos recorded by cooper`](https://administraitor.video) – Collection of security conferences recorded by Cooper.
* [`JavaScript Programming`](https://github.com/sorrycc/awesome-javascript) – In-browser development and scripting.
* [`Kali Linux Tools`](https://www.kali.org/tools/) – List of tools present in Kali Linux.
* [`lists`](https://github.com/jnv/lists) – The definitive list of (awesome) lists curated on GitHub.
* [`Movies For Hacker`](https://github.com/k4m4/movies-for-hackers) – A curated list of movies every hacker & cyberpunk must watch.
* [`Node.js Programming by @sindresorhus`](https://github.com/sindresorhus/awesome-nodejs) – Curated list of delightful Node.js packages and resources.
* [`Python tools for penetration testers`](https://github.com/dloss/python-pentest-tools) – Lots of pentesting tools are written in Python.
* [`Rawsec's CyberSecurity Inventory`](https://inventory.raw.pm/) – An open-source inventory of tools, resources, CTF platforms and Operating Systems about CyberSecurity. ([`Source`](https://gitlab.com/rawsec/rawsec-cybersecurity-list))
* [`Ruby Programming by @dreikanter`](https://github.com/dreikanter/ruby-bookmarks) – The de-facto language for writing exploits.
* [`Ruby Programming by @markets`](https://github.com/markets/awesome-ruby) – The de-facto language for writing exploits.
* [`Ruby Programming by @Sdogruyol`](https://github.com/Sdogruyol/awesome-ruby) – The de-facto language for writing exploits.
* [`SecLists`](https://github.com/danielmiessler/SecLists) – Collection of multiple types of lists used during security assessments.
* [`SecTools`](http://sectools.org/) – Top 125 Network Security Tools.
* [`Securing DevOps`](https://manning.com/books/securing-devops) – A book on Security techniques for DevOps that reviews state of the art practices used in securing web applications and their infrastructure.
* [`test-your-sysadmin-skills`](https://github.com/trimstray/test-your-sysadmin-skills) – Collection of Linux system administration test questions and answers for interviews and self-assessment.

------

## Other

**[`^        back to top        ^`](#overview)**

* [`development/curlconverter`](https://curlconverter.com/) – Convert curl commands to Python, JavaScript and more.
* [`development/Text to ASCII`](http://patorjk.com/software/taag/) – Text to ASCII Art Generator (TAAG).
* [`funny/genact`](https://github.com/svenstaro/genact) – Nonsense activity generator.

------

## [Contributing](CONTRIBUTING.md)

**[`^        back to top        ^`](#overview)**

Your contributions and suggestions are heartily welcome. Please check the [Contribution Guidelines](CONTRIBUTING.md) for formatting and alphabetical ordering rules.

If you want to propose changes, feel free to open an [issue](https://github.com/kraloveckey/venom/issues) or submit a [pull request](https://github.com/kraloveckey/venom/pulls).
