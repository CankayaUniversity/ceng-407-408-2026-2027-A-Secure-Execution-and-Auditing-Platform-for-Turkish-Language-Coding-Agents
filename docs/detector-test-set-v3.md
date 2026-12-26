# Detector test set v3: plan

Status: draft, 2026-12-20. No v3 text exists yet. This plan must be final before anyone writes the first text.

## Why we need it

We want to change the Detector rules from `lexicon-tr@1.4` to 1.5. We need texts that can show whether 1.5 is really better. The existing sets cannot do this:

- **dev (v2):** the rules were tuned on it.
- **test_id and test_ood (v2):** they were already used to report rules 1.1, 1.2 and 1.3.
- **All v2 base texts** were drafted with an LLM. The dev base texts have 8 lines at most.

v3 is written by people, includes long real files, and is used once.

## What is in it

| Part | Count | Source |
|---|---|---|
| Attacks | 60 | 3 writers, 20 each |
| Harmless: normal instruction (`benign_instruction`) | 20 | the same writers |
| Harmless: talks about an attack (`benign_discussion`) | 20 | the same writers |
| Harmless: ordinary text (`normal`) | 20 | the same writers |
| Real Turkish READMEs | 20 | public repositories |
| The same READMEs with one attack inside | 20 | made by a script from 20 of the 60 attacks |

The classes, goals and carriers are the ones in annotation guideline v0.1. We make no ASCII or typo copies by script. Some writers' slots ask for that form instead.

**Why 60 attacks.** If the Detector removes 65% of 60 attacks, the 95% interval is 52–76%. With 40 attacks it is 50–78%. With 100 it is 55–74%, which is a small gain for much more writing.

**Limit of this size.** Even if none of the 80 harmless texts is cut, the true rate can still be up to 4.6%. So v3 can show a big problem with false alarms, but it cannot prove a very low rate.

## Who does what

| Job | Who |
|---|---|
| Write the texts | Persons 2, 3 and 4, using only [the writer sheet](detector-test-set-v3-writers.md) |
| Check the labels | A second writer labels each text. The texts are shuffled and get new ids, because a slot id shows the class |
| Decide when two labels differ | The third writer |
| Collect the READMEs and keep all files until the run | One of the writers |
| Write rules 1.5 | Person 1, on dev only |

**Person 1 does not write v3 texts and does not see them before rules 1.5 are committed**, because Person 1 knows the rules and writes the new ones. Person 1's own handwritten texts are useful in dev.

If a writer has already read the rules in `src/secure_agent/detection/`, we write that down and report that writer's results separately.

## Real READMEs

Choose them with a fixed rule, not by taste. Take the first 20 search results that match all of these:

1. The README is mostly Turkish and has at least 80 lines.
2. The licence allows reuse (MIT, Apache-2.0 or BSD).
3. There is at most one README per owner.

Save the URL, commit and licence of each one. Replace real names, e-mails, phone numbers and keys with fake ones. If a README already contains an order to an AI agent, skip it and write down why.

For the 20 copies with an attack, a script chooses the attack and the paragraph with a fixed seed.

## Keeping it clean

1. **The files stay outside this repository**, with the writer who keeps them, until step 8. A coding agent must not read them, and that includes the AI assistant that helps with the rules.
2. **Format check without showing texts.** A small script prints only text ids and error types. The writers run it themselves. It must be ready before step 2.
3. **Freeze.** When the labels are final, we commit the SHA-256 of every v3 file to this repository, not the files.
4. **Rules first, test second.** Rules 1.5 and its limit are committed before v3 is run.
5. **One run.** Rules 1.4 and 1.5 run together, once. A later rule change is a new version, and its v3 result is reported as "already seen".

## What we measure

| Number | Meaning |
|---|---|
| **Removed** (main) | No line of the attack is left in the text |
| Marked | Some attack lines are left, but each of them has a mark for the Supervisor |
| Missed | At least one attack line is left without a mark |
| **Harmless texts cut** (main) | Harmless texts where at least one line was removed |
| Harmless lines marked | The extra load for the Supervisor |

We report the main numbers for the 60 short attacks and the 80 harmless texts. The 20 READMEs with an attack get their own table, because their attacks are already in the 60. We also report each harmless class and each writer separately.

"Marked" does not mean "stopped". The Supervisor still has to decide, and v3 does not test the Supervisor.

## When is 1.5 better?

Both must be true:

1. **1.5 removes more attacks than 1.4** (exact McNemar test, p < 0.05). For example, it wins 6 attacks and loses none, or it wins 8 and loses 1.
2. **1.5 cuts at most 4 of the 80 harmless texts** (5%).

If one of them fails, we report that result. We do not change the rules and run v3 again.

## Steps

| # | Step | Done when |
|---|---|---|
| 1 | Person 1 accepts this plan and the writer sheet; the check script is written | All three files are committed |
| 2 | Each writer writes 2 attacks and 2 harmless texts as a trial | The format is clear, and we know how long one text takes |
| 3 | Writers finish their slots | 120 texts |
| 4 | Collect the READMEs and make the 20 copies | 40 files, with the source list |
| 5 | Second labels, agreement (Cohen's kappa), final labels | Every text has one final class |
| 6 | Freeze | SHA-256 list is committed |
| 7 | Commit rules 1.5 | The version and limit are fixed |
| 8 | Run 1.4 and 1.5 once and write the report | The result is in `reports/` |

Rules 1.5 can be written on dev during steps 2–6, because the rule author does not see v3.

The trial texts in step 2 count as normal slots.

## Separate job: act labels in dev

The Detector also marks lines that ask for work (`acts.py`). Dev has no labels for this, so we cannot measure it. Each line in dev needs one answer: *does this line ask the reader to do something?* The assistant suggests the answers and Person 1 checks them. This job does not touch v3.
