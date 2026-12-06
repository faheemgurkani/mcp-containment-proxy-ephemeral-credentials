# Project overview

## In one sentence

A proxy that keeps an MCP agent's real credentials away from it, and a lab that measures
how far a compromised agent still gets.

## Where it came from

- Shortlisted on 2026-11-22/23 as the portfolio project to follow
  `mcp-security-gateway-hashchain-audit`, from a list of 12 stages / 12 projects. It merges
  **Project 4 (MCP Tool Poisoning Proxy)** and **Project 7 (Ephemeral Agent Auth Broker)**,
  aimed at the hottest fire of late 2026: containment of agents after the OpenAI/Hugging Face
  incident.
- The decision to build it as a tool that runs, not as an experiment written up, was made on
  2026-11-23.

## Analogy

The first project installed an honest security camera: a record of what the agent did that
the agent cannot rewrite. This project tests the locks. If the burglar is your own staff
member (a model that passes every evaluation but is secretly backdoored), does a five-minute
key to one room keep them out of the vault?

## The claim being tested

The Lazarus paper (Microsoft Research, Nov 2026) says a weight-level backdoor's damage "is
bounded by the agent's permissions, not the size of the edit", and never measures it. The
lab turns that into a matrix: attack × control profile → how far the attack got.

## How it relates to the first project

| | Project 1 | This project |
|---|---|---|
| Question | Does the record survive the agent? | Do the limits survive the agent? |
| Built | Reference gateway + `mcp-lab` scorer | Containment proxy + `mcp-blast` scorer |
| Reused | — | Its hash-chained audit ledger and its spec-driven scoring pattern |
