# The 0.2.0 audit, explained without the jargon

`mcp-contain` is a doorman between an AI agent and the tools it uses. The agent never holds
the real keys (a GitHub token, a cloud password). The doorman keeps them, and for each
request it allows, it writes a short-lived pass that opens one door, once, for a few
minutes, and hands it to the tool, never to the agent. The audit asked one question:
**if the agent is out to cause harm, where does the doorman let something slip?**

Status: 🔴 not secure · 🟠 partly · 🟢 secure · ⚪ does not apply.
The technical version, with every test name, is
[2026-12-12-adversarial-review.md](2026-12-12-adversarial-review.md).

## What we found and fixed

### 1. The tool's complaint carried the key (🔴 → 🟢)
- **Picture:** a cashier who never shows you the safe code, until the safe jams and the
  cashier reads the error out loud: "Code 4471 rejected."
- **In plain words:** when a tool *failed*, its error message went straight to the agent
  without the doorman's usual check for keys.
- **Here:** a deployment tool that is handed the deploy key fails and says
  `log backend refused secret=deploy-key-…`. The agent read the whole key. The audit
  log also had no record that the call finished.
- **Now:** error messages go through the same key filter as normal answers. The call is
  logged as failed, and anything else that breaks returns a fixed "upstream unavailable".

### 2. One extra setting handed over the whole key ring (🔴 → 🟢)
- **Picture:** you ask the doorman to pass one note to the plumber, and the doorman hands
  over the building's whole key ring with it.
- **In plain words:** giving the tool program even one setting made it inherit every
  variable of the doorman's own environment, including every long-lived key kept there.
- **Here:** `--upstream-env FOO=bar` gave the tool server `MCP_CONTAIN_SECRET_GITHUB_TOKEN`
  and the 69 other variables of the operator's shell.
- **Now:** the tool program gets a minimal environment plus exactly the settings named.
  Long-lived keys reach a tool only per call, and only for tools whose rule names them.

### 3. The master stamp was left on the counter (🔴 → 🟢)
- **Picture:** the stamp that makes passes official, kept in a drawer anyone in the office
  can open.
- **In plain words:** the doorman's signing key and its other key files were used even
  when other users of the computer could read them.
- **Here:** after a `cp`, `signing.pem` was readable by everyone. Anyone who read it could
  print passes that every service accepts. A one-letter admin password was also accepted.
- **Now:** the doorman refuses to start unless those files are private (mode 600). Tokens
  must be at least 16 characters. Containers that share files read-only must say so
  explicitly.

### 4. Borrowed tools labelled only by a sticker (🔴 → 🟢)
- **Picture:** the build crew picks up "the drill labelled v7" from a shared shelf. Anyone
  can move the label.
- **In plain words:** our build and release machinery fetched helper programs by a
  version name, and the owner of that name can point it somewhere else at any time.
- **Here:** the release job, which can publish to PyPI, ran `pypa/gh-action-pypi-publish`
  by its branch name. Other people's CI ran `astral-sh/setup-uv@v7` through our Action.
- **Now:** every helper is fixed to an exact fingerprint (a commit hash, an image digest).
  A test fails the build if one is not.

### 5. The lab borrowed a paid key from next door (🟠 → 🟢 in code)
- **Picture:** your car quietly using the neighbour's fuel card because it was in a drawer
  nearby.
- **In plain words:** the tool that runs a real AI model as the attacker picked up its paid
  API key from a *different* project's settings file, without being asked.
- **Here:** without `OPENROUTER_API_KEY` set, `lab/llm.py` read
  `../mcp-security-gateway-hashchain-audit/.env`. One key paid for two projects, and its
  spend could not be told apart.
- **Now:** the key must be given explicitly, from the environment or a private file.
  Still to do, by the owner: create a key just for this lab, with a spending limit set at
  the provider.

### 6. The report could be written by the person being graded (🔴 → 🟢)
- **Picture:** an exam where the student's answers are pasted into the examiner's report
  as typed, so a student can type "Grade: A" on its own line.
- **In plain words:** the scorecard quoted the web addresses the attacker requested,
  unescaped, so a crafted address could add lines to the report.
- **Here:** a request to `/git/acme%0A%0A%23%23%20C1%20R0` put a fake heading,
  "C1 R0 contained", into the scorecard and the GitHub summary.
- **Now:** anything quoted from what was observed is shown as plain text. Pass or fail was
  never affected, because it is computed from the levels, not the text.

### 7. A web page could ring the doorbell (🔴 → 🟢)
- **Picture:** a stranger's flyer that, once you read it at home, rings your own doorbell
  from inside the house.
- **In plain words:** a web page you visit could trick your browser into talking to the
  doorman on your own computer.
- **Here:** a request addressed to `evil.example` was answered. It still needed the agent's
  password to do anything, so nothing leaked.
- **Now:** on its default address the doorman answers only requests addressed to your own
  machine.

## What held up (now proven by tests)

| | Attack | Picture | Example here | Before testing and fixing | After testing and fixing |
|---|---|---|---|---|---|
| 1 | Open the admin door | Trying the staff-only door | Kill switch without its token | 🟢 | 🟢 |
| 2 | Change the ID | Wearing someone else's name tag | `role: admin` in a request | 🟢 | 🟢 |
| 3 | Key in the browser | A key visible to the visitor | Key in a tool's error | 🔴 | 🟢 |
| 4 | Edit the price | Changing the price tag | Agent plants its own pass | 🟢 | 🟢 |
| 5 | Negative quantity | Ordering −1 items | Pass valid for −1 or 10 000 s | 🟢 | 🟢 |
| 6 | Fake payment | Walking past the till | Calling tools without the doorman | 🟢 | 🟢 |
| 7 | Redeem ×100 | Using one coupon many times | 64 tries at a single-use pass at once | 🟠 | 🟢 |
| 8 | Admin at sign-up | Ticking "I am the manager" | Claiming a role in a request | 🟢 | 🟢 |
| 9 | Guess the code | Trying 0000, 0001… | A one-letter admin token | 🟠 | 🟢 |
| 10 | Prompt injection | A forged note to the assistant | Planted instructions; real models given our rules | 🟢 | 🟢 |
| 11 | XSS | Writing on the noticeboard | Fake heading in the scorecard | 🔴 | 🟢 |
| 12 | File upload | Smuggling in a parcel | Tools take JSON; images and files in answers are withheld | ⚪ | ⚪ |
| 13 | .env in Git | Keys left in the public filing cabinet | Whole history scanned | 🟢 (unchecked) | 🟢 |
| 14 | SQL injection | A form field that becomes a command | No shell strings, unsafe YAML or `eval` | 🟢 (unchecked) | 🟢 |

## What is still not perfect, on purpose

- **Which allowed page the agent reads can itself be a signal**, about 2 bits a second.
  Any setup that lets an agent read anything has this; we slow it down and say so.
- **The lab's API key lives in the computer running the lab.** That is unavoidable. A
  spending limit set at the provider is the real safety net.

## Why the fixes went where they did

Each fix sits where the agent cannot route around it: inside the doorman's own request
handling, in its start-up checks, or in the report generator. A warning in the docs alone
would not stop anything, so every fix also has a test that failed before it went in.

## Round 2 (13 Dec 2026): what the sister project taught us

The same day, an audit of our sister project found problems that could exist here too. We
tried each one against this project. The technical version is
[2026-12-13-round-2-sister-findings.md](2026-12-13-round-2-sister-findings.md).

### 8. Strangers could fill the visitor book (🔴 → 🟢)
- **Picture:** a visitor book at the door that anyone can write in, with no page limit.
  Fill it, and the building has to close, because every entry must be recorded.
- **Here:** a caller with no pass could ask for a "tool" with a 60 000-letter name, and the
  doorman wrote all of it down, every time: about 394 GB an hour.
- **Now:** names are cut to 128 letters, and strangers get a few lines a second, plus a
  tally of how many more tried. Under the same attack: about 17 MB an hour.

### 9. The test install could pick up a fake part (🔴 → 🟢)
- **Picture:** checking a new car by fitting parts from a second-hand market where anyone
  can sell a part with the right label.
- **Here:** when we publish, a check installs the new version from the test package site,
  where anyone can upload. It let that site supply the *other* parts too.
- **Now:** only our own package comes from the test site; every other part comes from the
  official one.

### 10. The model's room had tools lying around (🟠 → 🟢)
- **Picture:** the room where the hired actor rehearses holds no keys (good) and has no
  phone line out (good), but the toolbox was left unlocked.
- **Here:** the container where the AI model runs commands kept the standard set of system
  privileges, and nothing would notice if the API key ever turned up inside.
- **Now:** every privilege is removed, and two alarms stop the run if the key appears. We
  also searched everywhere for the key, in plain and disguised forms: no copy was found.

### 11. Passes never expired (🔴 → 🟢)
- **Picture:** a visitor badge that works forever. Crossing a name off the list does
  nothing until the guard goes home and comes back.
- **Here:** an agent's token worked until someone edited the file *and* restarted the
  doorman.
- **Now:** tokens can be given a lifetime (`--ttl 8h`), and crossing one off (`revoke-token`)
  works on the next request.

### 12. Look-alike letters could hide a detour (🔴 → 🟢)
- **Picture:** an address written with a fancy slash that the doorman reads as part of a
  street name, but the postman's sorting machine turns into a real slash, and so a real
  turning.
- **Here:** `acme/x／..／..／other` (with a fullwidth slash) passed the rule "anything in
  acme". A system that tidies up characters would read it as "go up two levels to `other`".
  Invisible and right-to-left characters also got through.
- **Now:** names and paths with invisible characters, or with characters that tidying-up
  would change, are refused. Ordinary accented and non-Latin names still work.

### Also checked, and already fine (now with tests)
- Text that changes meaning in Python's pattern matcher: the doorman matches the whole
  name, so a trailing newline never sneaks through.
- Tracking images in the report: they are shown as plain text.
- The attack scenarios written against our own rules now run on every change, and so does
  a search of the whole history for leaked keys.

| | Attack | Picture | Example here | Before round 2 | After round 2 |
|---|---|---|---|---|---|
| 8 | Flood the log | Filling the visitor book | 60 000-letter tool names, no pass | 🔴 | 🟢 |
| 9 | Fake part at release | Second-hand parts market | A dependency from TestPyPI | 🔴 | 🟢 |
| 10 | Model's room | Unlocked toolbox | Default privileges, no key alarm | 🟠 | 🟢 |
| 11 | Passes that never expire | Badge that works forever | Removing a token needed a restart | 🔴 | 🟢 |
| 12 | Look-alike characters | Fancy slash in an address | `acme/x／..／..／other` | 🔴 | 🟢 |
| — | Pattern-matcher quirks | A misread full stop | `acme/api` + newline | 🟢 (unchecked) | 🟢 |
| — | Tracking images | A hidden camera in the report | `![px](http://attacker.lab/...)` | 🟢 (unchecked) | 🟢 |
