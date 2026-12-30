# PurpleOps — Autonomous Purple Teaming Platform

> *Attack to Defend. Autonomously.*

The long-term goal is a set of agents that find vulnerabilities, suggest fixes and verify them. Today, the verify step is the part that works.

---

## What works today

| Part | Status |
|---|---|
| **Fix proof** (`src/proof`) | Works. Shows whether a security fix really worked, with evidence |
| API: login, scope check, campaign records | Works |
| Campaign engine (Red and Blue agents in a loop) | **Not built yet.** Campaigns return `failed` with a clear message |
| Dashboard | Shows sample data in several places |

## Prove a fix worked

Closing a ticket does not prove a hole is closed. Fix proof repeats the original
attack before and after the fix, tries it on related endpoints, and checks that
normal users still get through.

See it on a small demo shop. Nothing leaves your machine:

```bash
pip install -r requirements.txt
python -m demo.run
```

```
1. Ticket marked done, nothing deployed     NOT_FIXED
2. Only the reported endpoint patched       PARTIAL
3. Firewall blocks every quote mark         BREAKS_USERS
4. Firewall blocks this attack pattern      MITIGATED
5. Query fixed properly in the code         PROVEN
```

Use it on your own system. Only test what you own or have written permission to test:

```bash
export ALLOWED_TARGETS=staging.example.com

# Before the fix
python -m src.proof capture my-finding.yaml --target https://staging.example.com

# After the fix. --origin is optional: the app's address behind the firewall
python -m src.proof verify my-finding.yaml --target https://staging.example.com
```

Copy [`demo/case.yaml`](demo/case.yaml) to write your own finding. Results go to
`proofs/` as an HTML report and a JSON evidence file.

- **Exit codes for CI:** 0 proven, 1 problem found, 2 inconclusive, 3 could not run.
- **Normal traffic from AWS WAF logs:** `python -m src.proof import-waf-logs waf.jsonl`
- **Secrets:** write `${MY_TOKEN}` in a header. It is read from the environment and kept out of the evidence.
- **Tamper check:** set `PROOF_SIGNING_KEY`, then run `python -m src.proof check <file>.evidence.json`

**Limits.** It tests the requests you list, not every way to exploit a bug. It is
evidence for one finding, not a pentest, certificate or audit opinion.

---

## 🏗 Architecture (Hybrid AI + Deterministic)

This is the planned design. The LLM agents and the local workers exist, but the loop that connects them is not built yet.

**Cloud Brain (LLM Decision Makers)**
- `Campaign Coordinator`: Central routing and campaign state management.
- `Red Team Lead`: Formulates attack strategies based on recon data.
- `Blue Team Lead`: Formulates defense strategies based on vulnerability data.
- **Primary LLM:** DeepSeek (Default - highly cost-effective) with fallbacks to Ollama (local) and AWS Bedrock.

**Local Execution (Deterministic Workers)**
- 8 specialized agents (Recon, Scanner, Attack, Threat Detection, Hardening, Compliance, etc.) executing specialized tasks without LLM reasoning.
- Unified communication via the strict `TaskResult` contract.

---

## Quickstart

### 1. Spin up a vulnerable test target (Only test on sandboxes!)

```bash
docker run -d -p 8888:80 vulnerables/web-dvwa
```

### 2. Install & Configure PurpleOps

```bash
git clone https://github.com/JoshiAbhishek866/PurpleOps.git
cd PurpleOps

# Install dependencies
pip install -r requirements.txt

# Configure Environment
cp .env.example .env
```

**Edit `.env`**. Without `ALLOWED_TARGETS` and `JWT_SECRET`, the API refuses to start campaigns:
```env
ALLOWED_TARGETS=localhost,127.0.0.1
JWT_SECRET=   # openssl rand -hex 32

# Choose: deepseek, bedrock, or ollama
LLM_PROVIDER=deepseek
DEEPSEEK_API_KEY=your_key_here

# Required for WAF remediation capabilities:
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=your_aws_key
AWS_SECRET_ACCESS_KEY=your_aws_secret
```

### 3. Start the API

```bash
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

### 4. Run a Campaign (engine not built yet)

This needs a login token, and the campaign will report `failed` until the engine exists.

```bash
curl -X POST http://localhost:8000/api/v1/campaigns/start \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "target_url": "http://localhost:8888",
    "target_description": "DVWA local test",
    "max_attack_turns": 2,
    "max_defense_turns": 2
  }'
```

---

## Core Infrastructure

- **`src/llm/provider.py`**: Abstract LLM factory allowing instant switching between DeepSeek, Bedrock, and Ollama.
- **`src/agents/coordinator.py`**: State machine supervising the Red/Blue Team Leads.
- **`src/models/`**: Defines the `TaskResult` contract, providing a universal schema enabling deterministic agents to communicate flawlessly with the Cloud Brain.

---

## Roadmap

- [x] Unify Red/Blue systems into a single Coordinator hierarchy
- [x] Abstraction layer for LLM (DeepSeek integration)
- [x] Standardize Agent Communication (`TaskResult` contract)
- [x] Fix proof: before and after evidence for one finding
- [ ] Build the campaign engine
- [ ] Migrate Campaign State from DynamoDB to MongoDB
- [ ] Build and release standalone `purpleops` CLI package
- [ ] Deploy Cloud Brain to Railway

## License

MIT
