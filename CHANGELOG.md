# Changelog

## 1.1 — 22 December 2026

Pantheon Code and Pharos 1.0 were published on Thursday 17 December 2026. This list covers everything from Friday 18 December to Tuesday 22 December 2026.

### New

#### Authority levels
- **Low (Investigative)** reads, analyses and recommends. It never makes changes.
- **Medium (Partly Supervised)** can edit, build, test and run programs. It asks before a command changes a folder outside your project.
- **High (Autonomous)** does the same without asking. It can also run a data-gathering packet itself, when the packet was made for this Mac model and OS build.

#### Contained commands
- At Medium and High, commands run in a sandbox. They can write only to your project, the temporary folders and folders you have granted, and have no network access.
- `sudo`, `launchctl`, `diskutil`, `shutdown` and similar tools are blocked.
- System folders, whole disks, your home folder and Pantheon Code itself can never be granted.
- If the sandbox doesn't work on your Mac, contained commands are refused, not run unprotected.
- A command blocked by the sandbox is reported to the AI as a possible refusal, not as a fact about your system.
- Pantheon Code can list running processes (`ps`) at every authority level.

#### Concluded investigations
- You can now select a concluded investigation, read it and ask questions about it. Answers come only from its records, and nothing in it is changed or reopened.
- Opening a project with two or more investigations now asks which one you want. If there is only one, it opens.
- Your questions and the answers are kept with the investigation and included in its Export.

#### Pharos: classic Mac OS programs
- Pharos can decompile PowerPC and CFM-68K PEF files, using **Open Binary…**.
- Pantheon Code can ask Pharos to decompile chosen functions from a PEF file.

#### Anthropic
- Preferences has an optional **Workspace ID** for Anthropic, needed when an API key belongs to a whole organisation. It is sent only to Anthropic. Click Save and Relaunch after changing it.
- With Anthropic, choose **Chat Completions**. Anthropic does not support the Responses setting.

#### Appearance
- New icons for Pantheon Code and Pharos.
- Pantheon Code has a new landscape About window with the full artwork and updated text. Pharos also has new About artwork.

### Improved

- **Speed.** The window stays responsive as an investigation grows.
- **Waiting.** When Pantheon is waiting for you, the web page now says what for: a test result, an acquisition, Pharos, a dialog or your reply.
- **Test results.** Sending a message while a user test is outstanding now opens the Record Result question, with your message as its note. If the result is refused, your message goes back in the message box.
- **Investigation conversation.** Pantheon's progress notes appear in the conversation, in place of the run card. Selecting an investigation shows its latest 30 entries.
- **Development run card.** It shows Pantheon's own notes. The full list of steps is in the run's history.
- **Stop.** It cancels the current work without affecting the next run. If closing an investigation was waiting on that work, the close is tried again afterwards.
- **Less handed back to you.** The AI is told to run commands itself and ask you only for things a person must do.

### Fixed

- **Anthropic model list.** Refresh Models did not send a version header that Anthropic requires, so it could fail with error 400, "header is required".
- **Long investigations.** When a provider reports "prompt is too long", the investigation now continues with a smaller context.
- **Failed commands.** A command that didn't finish cleanly could block an investigation. The failure is now recorded, the AI is told, and work continues. Its result can't be used as verification.
- **Missing activity with some AI models.** Models such as GPT-6 Luna send only a summary of their reasoning with each step, so "What Pantheon has been doing" could be empty. The summary is now shown, and is never presented as a reply.
- **User tests.** A user test could stop with a permission error straight after the administrator password. A test that changes a file without installing one can now also list that file for backup.
- **Run details.** Selecting a run now shows its details. The details area had no height.
- **Compiling in Binary Lab.** A process limit stopped gcc from starting its compiler.
- **Project folders.** Hidden system folders at the top of the disk can't be used as a project, and the home-folder check now covers every project.

### Known limits

- After you resume a run at High, granted folders are not remembered. They are granted again automatically when needed.
- A data-gathering packet also matches another Mac of the same model with the same OS build.

## 1.0 — 17 December 2026

First public release of Pantheon Code and Pharos.
