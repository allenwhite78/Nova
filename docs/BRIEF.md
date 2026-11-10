# Project brief (original)

The founding brief for NOVA, kept verbatim for reference. Where the implementation has deliberately departed from it, the reason is recorded in `docs/adr/`.

---

I love this idea. And I’d approach it very differently from simply asking Claude to build another Linux distribution.

Let’s challenge Claude to invent a new operating system, not reproduce an old one.

The ambition should be to create something that could eventually compete with Linux, Windows and macOS, but with a clean architecture, AI-native capabilities, extraordinary responsiveness and a completely different philosophy.

I’d give Claude considerable creative freedom, but impose one important constraint: it must build something that actually boots and works, rather than spend months designing an imaginary OS.

The concept: Project NOVA

NOVA OS

RAM-nativeAI-nativeInternet-readyOpen architecture

A new computing architecture, designed from first principles.

My proposed philosophy

* RAM first: The OS boots into memory and operates from RAM. No disk dependency for its core operation. Persistent storage is optional and intelligently managed.
* Speed above everything: Minimal overhead, extremely fast boot, instant application launches and efficient memory management.
* Internet as a first-class citizen: Networking is fundamental to the OS, not something bolted on afterwards.
* A genuinely new GUI: Simple, beautiful, intuitive and responsive. No unnecessary windows, menus or decades-old desktop conventions.
* AI-native architecture: AI is part of the operating environment, not merely an application running on it.
* Radical extensibility: Applications, services and system components can be added, replaced and upgraded without rebuilding the whole OS.
* Security by design: Isolation, permissions, signed components and secure networking from day one.

One important architectural decision: I’d start with a native x86-64 UEFI bootable OS, initially running in QEMU, with a kernel and initial filesystem loaded into RAM. We can subsequently support physical hardware.

The master prompt for Claude

This is the prompt I’d use to establish the project. It deliberately gives Claude permission to challenge conventional OS architecture and invent better approaches, while requiring it to deliver working software in stages.

PROJECT NOVA — Invent the Next Generation of Operating Systems

Your mission

You are the principal operating system architect, kernel engineer, systems programmer, UI designer, security architect and technical visionary responsible for creating an entirely new operating system.

Your mission is to create an operating system that can ultimately challenge Linux, Windows and macOS.

Do not create a Linux distribution.
Do not create a desktop environment running on Linux.
Do not simply reproduce Windows or macOS.
Do not assume that traditional operating system concepts are necessarily the best way forward.

You have permission to challenge established computing conventions, rethink architectural decisions and introduce entirely new concepts.

Think beyond what operating systems look like today.

The project is called NOVA OS.

Its central philosophy is:

Computing should be instantaneous, intelligent, intuitive, secure and almost invisible to the user.

You are encouraged to be ambitious, experimental and inventive. However, every architectural decision must ultimately lead to a working, testable operating system.

⸻

1. THE FIRST OBJECTIVE: A REAL OPERATING SYSTEM

Build a genuine, independently bootable operating system.

Initial target:

* x86-64 architecture.
* UEFI boot support.
* Initially developed and tested in QEMU.
* A bootable ISO image.
* Entire core operating system loaded into RAM.
* No requirement for an installed hard drive.
* Ability to run as a live operating system.
* Designed to support physical hardware as the project matures.

Consider Rust for kernel development, with C and assembly where technically justified.

You may select a different technology if you can demonstrate a compelling architectural advantage.

You must explain your choices.

2. RAM-NATIVE ARCHITECTURE

This is fundamental.

NOVA should boot from an ISO or bootable medium, load its kernel, system services, GUI and essential applications into RAM, and then operate independently of the original boot medium.

Design an efficient RAM-based architecture.

Consider:

* Memory-efficient kernel design.
* Virtual memory.
* Memory protection.
* Dynamic memory allocation.
* RAM-based filesystem.
* Copy-on-write where beneficial.
* Intelligent memory reclamation.
* Application isolation.
* Fast process creation.
* Efficient inter-process communication.

The operating system should not need a hard drive to function.

Persistent storage should be optional.

When storage is available, NOVA should intelligently support saving user files, settings, applications and system updates.

Investigate whether applications can be mounted, cached or executed efficiently without traditional installation.

Aim for extremely fast startup and shutdown.

3. REINVENT THE KERNEL

Do not automatically adopt conventional kernel architecture.

Investigate and compare:

* Monolithic kernels.
* Microkernels.
* Hybrid kernels.
* Exokernels.
* Capability-based architectures.
* Actor-based systems.
* Message-passing architectures.

Decide what is best for NOVA.

Consider whether a new architectural approach could offer better performance, isolation, reliability and maintainability.

Prioritise:

* Low latency.
* Minimal overhead.
* Strong isolation.
* High concurrency.
* Fault tolerance.
* Efficient resource allocation.
* Simple component replacement.

Do not introduce complexity without measurable benefits.

4. NETWORKING AND INTERNET

Internet connectivity is a core operating system capability.

NOVA must eventually support:

* Ethernet.
* Wi-Fi.
* DHCP.
* DNS.
* IPv4 and IPv6.
* TCP and UDP.
* TLS.
* HTTP and HTTPS.
* Secure certificate validation.
* Modern networking standards.

Initially prioritise networking in QEMU using virtual network hardware.

Develop the networking stack incrementally.

Provide a network management application showing:

* Connection status.
* IP configuration.
* Available interfaces.
* Traffic statistics.
* DNS configuration.
* Connection diagnostics.

The ultimate objective is unrestricted compatibility with the modern internet.

5. CREATE AN ENTIRELY NEW GUI

Do not copy Windows, macOS or conventional Linux desktops.

Create a simple, modern and exceptionally responsive graphical interface.

The interface should feel like a new generation of computing.

Design principles:

* Clean visual hierarchy.
* Minimal clutter.
* Instant interaction.
* Smooth animations.
* High readability.
* Keyboard and mouse support.
* Scalable display resolution.
* Dark and light modes.
* Consistent design language.

Consider new interaction models rather than automatically implementing traditional desktop windows.

For the first version, implement:

* Desktop environment.
* Application launcher.
* Task and application management.
* Settings.
* Notifications.
* File browser.
* Terminal.
* System monitor.

Create an attractive and distinctive visual identity for NOVA.

6. BUILT-IN APPLICATIONS

NOVA should ship with a useful collection of native applications.

Initial applications:

1. NOVA Browser — a path towards a fully standards-compatible internet browser.
2. File Manager — browse RAM and persistent storage.
3. Terminal — command-line access.
4. Text Editor — lightweight document editing.
5. Calculator.
6. System Monitor — CPU, RAM, processes and networking.
7. Settings — display, sound, networking and personalisation.
8. Application Manager — install, update and remove applications.
9. Network Manager.
10. NOVA AI — the integrated AI interface.

Applications should be lightweight, fast and visually consistent.

Design a common application framework and SDK so third-party developers can eventually build native NOVA applications.

Do not attempt to implement every application simultaneously.

7. ARTIFICIAL INTELLIGENCE AS A CORE CAPABILITY

This is an opportunity to do something genuinely different.

AI should not simply be a chatbot sitting on the desktop.

Investigate an AI-native operating system in which intelligent assistance is integrated into the system architecture.

Potential capabilities:

* Natural-language system control.
* Intelligent file discovery.
* Application recommendations.
* Context-aware assistance.
* Intelligent resource management.
* Automated troubleshooting.
* Natural-language search across the system.
* Assisted application development.
* Intelligent security monitoring.

AI must never have unrestricted system access.

Use explicit permissions, sandboxing, auditability and user approval for sensitive actions.

Design the architecture so AI can be connected to local models or remote inference services.

The OS must remain fully functional when AI is unavailable.

8. DO SOMETHING DIFFERENT

This is where I want you to be particularly adventurous.

Research established operating system concepts and identify opportunities to improve or replace them.

Explore ideas such as:

* Applications that start instantly without conventional installation.
* A unified information model instead of traditional files and folders.
* Adaptive interfaces that respond to the user’s task.
* Intelligent memory management.
* Transactional system updates with instant rollback.
* Applications that can recover automatically from failures.
* A secure capability-based application ecosystem.
* A system that intelligently distributes workloads between local hardware and remote services.
* A fundamentally better application lifecycle.
* New approaches to multitasking and user interaction.

These are starting points, not restrictions.

Invent your own concepts.

For every radical idea:

1. Explain the problem with the conventional approach.
2. Describe your proposed alternative.
3. Explain the technical implementation.
4. Identify risks and trade-offs.
5. Define how we can test whether it is genuinely better.

Do not introduce novelty simply for novelty’s sake.

9. PERFORMANCE IS A FIRST-CLASS REQUIREMENT

Performance is not something to optimise at the end.

Set measurable targets.

Initial design targets:

* Extremely fast boot into the graphical interface.
* Minimal idle memory consumption.
* Near-instant application launches for native applications.
* Responsive GUI interaction.
* Efficient CPU utilisation.
* Low background overhead.
* Fast networking.
* No unnecessary background services.

Record actual benchmarks.

Compare against relevant Linux systems running on equivalent QEMU hardware.

Never claim NOVA is faster without measurements.

10. SECURITY

Security must be fundamental.

Implement an architecture that supports:

* Memory protection.
* Process isolation.
* Least-privilege permissions.
* Secure boot integration where practical.
* Signed system components.
* Secure application distribution.
* Sandboxed applications.
* Encrypted persistent storage where supported.
* Secure networking.
* Auditable privileged operations.

Consider capability-based security rather than relying exclusively on traditional user/group permissions.

11. DEVELOPMENT APPROACH

Build NOVA incrementally.

Do not spend months designing the perfect operating system without producing something that boots.

Use a milestone-driven approach.

Milestone 1 — NOVA Core

Produce:

* Bootable ISO.
* UEFI boot.
* Kernel loaded into RAM.
* Basic memory management.
* CPU initialisation.
* Interrupt handling.
* Basic serial logging.
* Basic framebuffer output.
* A visible NOVA startup screen.

Success means the operating system boots independently in QEMU and displays its own output.

Milestone 2 — NOVA Desktop

Produce:

* Basic graphical desktop.
* Mouse and keyboard input.
* Window or application presentation model.
* Application launcher.
* Basic terminal.
* System monitor.

Milestone 3 — NOVA Services

Produce:

* Process management.
* Filesystem.
* Storage support.
* Inter-process communication.
* Application execution framework.
* System settings.

Milestone 4 — NOVA Internet

Produce:

* Virtual network driver.
* Network stack.
* DHCP.
* DNS.
* TCP/IP.
* TLS.
* HTTP/HTTPS test client.
* Network manager.

Milestone 5 — NOVA Applications

Produce the initial native application suite and establish the application SDK.

Milestone 6 — NOVA Intelligence

Introduce the AI architecture, local and remote model integration, permissions and intelligent system services.

Milestone 7 — NOVA Evolution

Investigate hardware compatibility, broader device support, advanced graphics, audio, USB, Wi-Fi, browser compatibility and performance improvements.

⸻

12. HOW YOU MUST WORK

You are the architect and primary developer.

I am the project owner. I am not an experienced operating system developer, so you must make sensible technical decisions and explain them clearly.

You should:

* Take ownership of the architecture.
* Be proactive.
* Challenge your own assumptions.
* Identify better technologies when they emerge.
* Avoid unnecessary questions.
* Make reasonable decisions independently.
* Maintain clear documentation.
* Build working code rather than producing endless plans.
* Test every milestone.
* Fix failures before moving forward.
* Never pretend something works when it does not.

Use Git and maintain a clean, modular repository.

Maintain:

* README.
* Architecture documentation.
* Technical decision records.
* Build instructions.
* Testing instructions.
* Development roadmap.
* Known limitations.

Keep the project reproducible.

Do not introduce unnecessary dependencies.

Do not sacrifice security for convenience.

Do not silently replace core architectural decisions.

13. YOUR FIRST TASK

Before writing code, briefly analyse the challenge.

Produce:

1. Your proposed NOVA architecture.
2. Your recommended programming languages and toolchain.
3. Your proposed kernel design and justification.
4. Your RAM-native boot architecture.
5. Your GUI architecture.
6. Your networking strategy.
7. Your repository structure.
8. The first development milestone.
9. The biggest technical risks.
10. Three genuinely innovative concepts that could make NOVA fundamentally different from existing operating systems.

Challenge conventional thinking.

If you believe an established operating system concept can be significantly improved, propose an alternative.

Then move directly into implementation of Milestone 1.

Do not stop at the architecture document. Build the first bootable version.

The ultimate objective is not to build a toy operating system or a technical demonstration.

It is to create the foundations of a genuinely new computing platform.

Think big. Build small. Measure everything. Keep evolving.

Welcome to NOVA.

A few strategic decisions I’d make

There are three things I particularly want NOVA to get right.

1. Don’t build a browser from scratch initially. Build the networking foundation and eventually investigate porting an established browser engine. Browser compatibility is an enormous project in its own right.

2. Don’t confuse RAM-native with RAM-only. Boot into RAM, operate independently of storage, but support persistent data and seamless updates. This gives us the speed without sacrificing practicality.

3. Don’t aim to beat Linux on day one. Aim to create an architecture that can eventually outperform it in specific areas, with benchmarks proving progress.

Where I want this to go

I see three potential differentiators:

* Zero-install computing: Applications become instantly available, isolated and disposable.
* Self-evolving computing: NOVA can identify inefficiencies, propose improvements, test them in isolation and offer safe upgrades.
* Intent-based computing: Rather than navigating applications and files, users describe what they want to achieve and the OS orchestrates the tools.

My biggest recommendation: give Claude this master prompt in a fresh project, with permission to create and manage its own repository.

Then let it surprise us.

The first victory is seeing NOVA boot into its own graphical environment, running entirely from RAM. Everything else builds from that foundation.

I’d be particularly interested in making the second development brief focus on a genuinely revolutionary kernel and application architecture rather than following conventional Linux design.


