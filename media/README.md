# Encompute product animations

These are six animations written as code and rendered frame by frame. All
numbers on screen are taken from the logs of the published **v0.3.5** release.
Logs can be found in [`recordings/v0.3.5/`](recordings/v0.3.5/). Anything that
is not from a run is labelled as a concept or schematic on screen.

| Animation | Length | What it shows | Source of every number |
|---|---|---|---|
| `flagship`: Computing without seeing the data | 20 s | A Python scoring function compiled, encrypted, evaluated with CKKS on OpenFHE by an evaluator without the secret key, decrypted and compared with the plaintext result | `flagship.log` (example 01's model, the CLI's remote evaluator, receipt verification) |
| `healthcare`: Confidential healthcare AI | 27 s | Three simulated hospitals fine-tune a shared model on synthetic records with patient-level DP-SGD and secure aggregation | `healthcare.log` (example 16's API, three synthetic hospitals) |
| `governance`: Governed computation | 20.5 s | Owner authorizations, plan, secure aggregation with differential privacy, privacy budget and trust report; then three refusals | examples 10, 06 and 09 |
| `collaboration`: Confidential AI collaboration | 29.6 s | Two hospitals fine-tune a model owner's BERT classifier with Transformers + PEFT LoRA; export as standard PEFT files | example 17 |
| `architecture`: Architecture overview | 19.6 s | SDK, compiler, runtime, backends, confidential AI and governance, built up layer by layer | `architecture.json`, read from the v0.3.5 source tarball |
| `brand`: Brand loop | 8 s | The approved logo assembling from its three bars; "Confidential Computing. Private AI." | none (no claims) |

Each animation is delivered as:

| Format | File | Use |
|---|---|---|
| GIF, 1200 px wide, 15 fps, loops | `output/gif/<anim>.gif` | README, docs |
| MP4, 1920×1080, 30 fps, H.264 | `output/mp4/<anim>.mp4` | LinkedIn, YouTube, website fallback |
| WebM, 1920×1080, 30 fps, VP9 | `output/webm/<anim>.webm` | website autoplay |
| MP4, 1080×1080, 30 fps | `output/social/<anim>-square.mp4` | square social posts (its own layout, not a crop) |
| PNG stills at 2× | `output/png/<anim>-wide.png`, `<anim>-square.png` | thumbnails, Open Graph cards |

`output/` is not committed. Build it with the steps below.

## What is real and what is not

Accuracy, errors, ε values, round counts, key and envelope sizes, timings,
verdicts and error codes are parsed from the logs using
[`scripts/extract.py`](scripts/extract.py) or the capture scripts. A scene will
throw an error and not render if a value it needs is missing.

All patient records and clinical notes are synthetic. They are generated
through the release's own examples and the hospitals are simulated.

Training runs will use the mock attestation provider. This provider does not
provide any hardware-level confidentiality. All scenes that depend on this say
so on screen.

The architecture diagram is an illustration. The BERT block diagram and the
motion of ciphertext between boxes are also illustrations. These are tagged as
"concept" or "schematic" on screen. The architecture scene will check each
connector against `crates/*/Cargo.toml` in the release source. It will refuse
to render if a dependency is missing or if the evaluator crate depends on
client crypto.

No benchmark comparisons or customers are shown in the animations and no
certification claims are made. No hardware attestation results are shown
either. The timings in the flagship animation are from one laptop (Apple M3
Max). It is mentioned in the animation. The Linux captures were running using
emulation and therefore, the timings are not shown.

## Rebuild

Requirements: Node 20+, Python 3.11+, FFmpeg (with libx264 and libvpx),
Gifsicle, ImageMagick 7, and Docker for the Linux captures.

```sh
cd media
npm ci
npx playwright install chromium

# 1. Capture real runs of the published release (checksums are verified
#    against the release's SHA256SUMS before anything runs). The logs show
#    the capture folder as <media> and the home folder as ~.
scripts/capture.sh flagship 01 03 04 06 08 09 10 11 12 14
scripts/capture-linux.sh healthcare 15 16 17   # PyTorch examples, see below

# 2. Turn logs and the source tarball into the JSON the scenes read.
scripts/extract.py
scripts/extract_architecture.py

# 3. QA, render, encode, contact sheets: all six, or name some.
scripts/build.sh
scripts/build.sh flagship brand

# 4. Playback checks: decode every file, frame counts, GIF size and loop.
scripts/check-outputs.py
```

In macOS we have OpenFHE and PyTorch loading two OpenMP runtimes in one
process which makes the process abort. This is documented in the release's
`KNOWN_LIMITATIONS.md`. The abort can be found in the log
`recordings/v0.3.5/macos-openmp-limitation-example-15.log`. Therefore, the
PyTorch captures are running in a `linux/amd64` Ubuntu 24.04 container with
the Linux wheel and CLI.

Useful while editing a scene:

```sh
python3 -m http.server 8080        # any static server rooted at media/
# open http://localhost:8080/scenes/player.html?anim=flagship&play=1
node scripts/render.mjs flagship --times 3,9.5,14   # stills in output/qa/
node scripts/qa.mjs flagship --format square        # clipping, overlap, contrast
```

## How it works

Each scene in `scenes/` exports `setup(ctx)` and `render(t)`. The render
function is a pure function of time. That means any frame can be rendered on
its own and the same inputs will always give the same frame.

The `components/` folder contains the shared look. This includes design tokens
in `design.css`, the live SVG logo in `logo.js`, captions, tags, and easing.
The geometry of the logo is measured from the approved artwork and will never
be redrawn.

`scripts/render.mjs` is used to drive headless Chromium using Playwright and a
local static server. It is used to seek to each frame and write a PNG. Four
pages are working in parallel.

`scripts/qa.mjs` will sample the page over time. It will fail on any clipped,
overflowing, or overlapping text. It will warn on any unexpected line wraps
and any text below the WCAG contrast ratio of 4.5:1 or 3:1 for text size at
24px and above.

`scripts/encode.sh` writes the MP4 (x264, CRF 16), the WebM (VP9, CRF 30) and
the GIF. The GIF uses a different palette for each animation, Bayer dithering
and Gifsicle with `-O3 --lossy=30`. The backgrounds are static to make sure
that the GIF is under 5 MB.

Fonts: Inter and JetBrains Mono from `@fontsource` (SIL Open Font License).

## Hosting

The encoded files should stay out of git history and can be regenerated from
this folder.

For the GitHub README we can add the GIFs and MP4s to a GitHub release as
release assets. These assets would not add to the repository. We can also
upload them in the GitHub web editor and they would be served from
`github.com/user-attachments/`. Only files uploaded this way will allow us to
add inline video to the README. A GIF would work from either place.

The website's Content-Security-Policy allows for images and media only from
its own origin. It sets `img-src 'self'` and has no `media-src`. Therefore,
`default-src 'self'` will apply to video. The WebM, MP4, and PNG poster should
be copied to the site's `public/` folder and not linked to GitHub.

## Alt text and captions

**flagship.** Alt: "Animation: a Python scoring function over 32 features is
compiled with Encompute. The client encrypts the input, an evaluator that holds
no secret key computes on the ciphertext with CKKS on OpenFHE, and the client
decrypts 0.711288, against a plaintext result of 0.711375: an absolute error
of 8.7e-05 within the declared 1e-3." Caption: "A real run on the v0.3.5
release. The evaluator never holds the secret key."

**healthcare.** Alt: "Animation: three simulated hospitals fine-tune a shared
model on synthetic patient records that stay on their own workers. Clipped,
noised updates pass through secure aggregation; held-out accuracy rises from
0.380 to 0.740 over 20 rounds while each hospital spends ε 1.75 of a 3.00
patient-level privacy budget." Caption: "Synthetic data, simulated hospitals,
development attestation. Not a clinical result."

**governance.** Alt: "Animation: a computation request passes owner
authorization, policy and planning, execution over masked contributions with
differential privacy (ε 1.558 of 3.0 spent) and a trust report ending in TRUST
REQUIREMENTS SATISFIED. Three refusals follow: a marketing purpose refused at
compile time, a sixth round refused by the privacy budget, and a revoked
authorization that fails verification." Caption: "Outputs from the release's
own examples. Workload attestation was not part of this run."

**collaboration.** Alt: "Animation: two simulated hospitals fine-tune a model
owner's BERT classifier with Hugging Face Transformers and PEFT LoRA (1,090
trained parameters). The base weights stay frozen and each hospital's notes
stay on its own worker. After 20 rounds of clipped, noised, securely
aggregated updates, held-out accuracy rises from 0.792 to 0.982 at ε 2.57 of
3.0 per hospital, and the adapter exports as standard PEFT files." Caption:
"Tiny local model, synthetic notes, CPU, development attestation."

**architecture.** Alt: "Animated diagram: the Python SDK and CLI; a Rust
compiler with an SSA IR, range, overflow and privacy analyses, and CKKS and
exact plans; a runtime in which only the client holds the secret key and the
evaluator receives checksummed envelopes; OpenFHE CKKS and BinFHE
(production), OpenFHE BGV (supported subset) and TFHE-rs (research only);
confidential AI and governance features." Caption: "Concept diagram. Each
connector is a crate dependency in the v0.3.5 source."

**brand.** Alt: "The Encompute logo assembles from three slanted bars,
followed by the wordmark and the line 'Confidential Computing. Private AI.'"
