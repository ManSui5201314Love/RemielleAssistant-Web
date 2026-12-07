# Three home designs: updated user requirements

The user explicitly requested direct implementation and corrected the first draft:
- Reference m7a.top for practical content density, feature detail, getting-started, download, FAQ and community structure.
- Follow Apple HIG visual principles and Apple product-site motion: purposeful scroll linkage, layering, smooth transitions, and reduced-motion support.
- Three different page structures and interactions, not light/dark themes.
- No invented user counts, download counters, game-account data or chat transcripts.
- Avoid nested round cards and unnecessary explanatory copy.
- Installer and portable downloads go directly to GitHub Releases.
- Deliver HTML file previews in the existing output folder.

Implemented directions:
1. Product portal: horizontal hero, real task UI, capability shortcuts and eight-function grid.
2. Editorial product presentation: wide art, asymmetric headline, scroll-linked sticky product screens and chapters.
3. Application workspace: sidebar navigation, real screenshot panels, panel transitions and image lightbox.

All three include actual release download choices, three-step setup, FAQ, community links and explicit unreleased status for source candidates. They share source facts, not page markup.

Validation: Astro type check/build, release-data tests, desktop/mobile browser QA, workspace controls, lightbox/Escape, scroll-linked panels, reduced-motion mode, and portable HTML export. No remote deployment or cloud configuration is part of this redesign.

