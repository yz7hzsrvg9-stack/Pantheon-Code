# Pantheon Code

**Version 1.1** — see [what's new](CHANGELOG.md).

**A native agentic IDE and autonomous technical investigation environment for PowerPC and Intel Macs running Mac OS X Leopard.**

Pantheon Code brings modern AI-assisted development and evidence-driven technical investigation to classic Macs. Written in Objective-C using Cocoa and AppKit, it is designed to run natively on legacy hardware using the available Mac OS X development and diagnostic tools.

Unlike a conventional AI chat client, Pantheon Code can work towards an objective: examining files, performing supported actions, evaluating results and adapting its approach as it learns.

It has two equally important working environments: **Development** and **Investigation**.

## Agentic development

Pantheon Code is an integrated development environment that combines a native source editor with an AI agent capable of working across an existing project.

- Examine project structure, source files, resources and build settings.
- Generate source code and make coordinated changes across multiple files.
- Build Xcode projects, examine compiler diagnostics, make corrections and rebuild.
- Run and diagnose software using the available development tools.
- Review recorded source changes and revert supported edits.
- Browse files, search the workspace, inspect build results and use an integrated terminal.

Give Pantheon Code a development objective, and it can carry out the work in successive steps, using actual build and test results to inform its progress.

## Autonomous investigation

Pantheon Code can investigate technical problems using a structured, evidence-driven approach rather than simply proposing an answer.

- Form and test hypotheses, retaining supporting and contradictory evidence.
- Compare software components and operating system releases.
- Identify gaps in available evidence and arrange further collection.
- Request structured tests on genuine target hardware.
- Retain investigation knowledge across multiple runs and interruptions.
- Record conclusions, supporting findings and unresolved questions.
- Export a readable account of the investigation for sharing or further analysis.

This makes Pantheon Code particularly useful for operating system restoration, historical software research, compatibility problems and understanding undocumented behaviour.

### Binary Lab

The integrated Binary Lab supports analysis of existing software and system components, including Mach-O executables, frameworks and kernel extensions. It provides facilities for examining binary structures, symbols, dependencies and disassembly, comparing artefacts and obtaining relevant files from disk images.

Acquisition packages (ACQ) and user-test packages (UTEST) allow the investigation to extend across other machines and operating system installations. When further assistance is required, Pantheon Code waits for the user to return the requested evidence or test results.

An optional companion application, **Pharos**, can extend binary analysis through Ghidra-assisted decompilation on an Apple Silicon Mac. Decompiler output is an analytical aid, not recovered original source code; its limitations must be taken into account.

## AI provider independence

Pantheon Code is designed to be independent of any single AI model, provider or compatible API endpoint.

- Configurable AI providers and custom compatible endpoints.
- Support for the Responses and Chat Completions APIs.
- Configurable model settings, including context limits and supported reasoning options.
- Token usage and estimated cost reporting.
- Context management for extended tasks.

Inference takes place through the configured service rather than requiring a modern AI model to run on the classic Mac itself. Model capabilities, API compatibility, costs and results vary by provider and configuration.

## A real-world investigation

During development, Pantheon Code was used to investigate SMB and AFP networking on an experimental PowerPC build of Snow Leopard. It compared system components, requested additional evidence, developed candidate repairs and conducted tests on a real Power Mac G5.

Both protocols were restored to working operation in the tested environment. The investigation was conducted against the earlier A5 community build; this is a demonstration of Pantheon Code's investigative capabilities, not a claim that later community builds require the same fixes.

## System requirements

- Mac OS X 10.5.8 Leopard.
- PowerPC or Intel Mac.
- Xcode 3.1.4 and the Leopard SDK for native development and compilation.
- Access to a supported AI provider or compatible API endpoint.
- Optional Apple Silicon Mac with Pharos for supported decompilation tasks.

The application targets PowerPC and Intel Leopard systems. Native investigative testing during development was performed on a Power Mac G5. Compatibility with individual hardware configurations and third-party tools may vary.

## Getting started

1. Obtain the application or [build it from the supplied source](BUILDING.md) using the appropriate Leopard-era Xcode toolchain.
2. Configure an AI provider, endpoint and model in Pantheon Code.
3. Open a source workspace for Development, or start an Investigation with a clearly defined objective.
4. Review the agent's progress, evidence and changes. Respond to requests for tests or further evidence when required.

AI services may charge for API usage. Choose a capable model and monitor usage during extended tasks.

## Building from source

See [BUILDING.md](BUILDING.md) for requirements and instructions for both Pantheon Code and Pharos. They share this repository but are built separately: Pantheon Code on a classic Mac with the Leopard toolchain, and Pharos on an Apple Silicon Mac with modern Xcode. See also the [Pharos companion guide](Pharos/README.md).

## Design philosophy

Pantheon Code was developed for the classic Mac community, with an emphasis on native software, modest hardware requirements, practical autonomy, transparency and evidence-based reasoning.

It is intended as a tool for developers, researchers and knowledgeable enthusiasts, not a replacement for human judgement. AI-generated changes and conclusions can be wrong. Review proposed changes, keep backups and test repairs on non-critical systems before applying them elsewhere.

The [Management Charter](CHARTER-CURRENT.md), including amendments through 16 December 2026, sets out the division of responsibility between the model, application and user.

## Privacy and distribution

Keep API credentials, personal workspaces, investigation records and Application Support data out of the public repository. Remember that relevant source material and evidence may be sent to the AI service you configure.

Only import, analyse and share material that you are permitted to use. Proprietary operating system files and SDKs obtained during investigations should not be included in the repository or redistributed without permission.

## Licence

Copyright (C) 2026 David Robinson. Pantheon Code and Pharos's original project code is released under the GNU General Public Licence, version 2 or, at your option, any later version (GPL-2.0-or-later). See [LICENSE](LICENSE).

See [COPYRIGHT](COPYRIGHT) for the scope of the original project grant and the Ghidra exporter clarification. Third-party components retain their respective copyright and licence terms. See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Pantheon Code is provided without warranty, to the extent permitted by applicable law.

## Related project

[Pantheon](https://github.com/yz7hzsrvg9-stack/Pantheon) — a native multi-provider AI chat client for classic PowerPC and Intel Macs.

---

**Develop software. Investigate systems. Understand why things work — or why they do not.**
