# AQX Sports Analytics Data Bowl 3.0: Winning Idea Dossier

> **Status:** Idea selected; no product name assigned; Tier-0 foundation in
> progress. No football metric, evaluation result, or production deployment is
> implemented or claimed yet; see `README.md` for the current executable state.
> **Submission deadline:** August 15, 2026 at 11:45 PM PT.
> **Ground truth:** [HACKATHON.md](./HACKATHON.md) remains authoritative for rules, form fields, eligibility, and links.

## Final decision

Frame-level football analysis that measures which defender repeatedly breaks the fitted back line, with censoring-aware validation against recorded offside events.

## Why this document exists

This is the recovered and finalized output of the Claude Opus 5 Max brainstorming session, including its ruthless elimination, rubric scoring, adversarial review, committed scope, technical architecture, early kill test, build order, demo plan, and honest failure modes. Descriptive phrases below are concept labels only, not a project name.

## Pass 1 — Kill

1 — Commit-point tunneling. Already exists. Public pitch-tunneling leaderboards have been around since ~2017; you'd spend four days re-deriving a known concept, and the one new part (estimated commit time) is likely unidentified — a failure you discover on Day 4, not Day 1.

2 — The breathing zone. Already exists. Umpire Scorecards is a real, popular product doing umpire zone accuracy; your differentiator is a within-game drift effect that a permutation test will probably declare null, leaving you with an animation of noise.

3 — Serve-location minimax. Out of scope — the data cannot support the inference. Forty ad-court break-point second serves per player, times hundreds of player-state cells, under FDR control: the honest answer is "cannot reject randomisation for anyone," and the demo requires a non-null.

4 — Back-line synchronisation error. Survives.

5 — The carom field. Out of scope. The 2015-16 SportVU release is grey-provenance scraped data from a closed endpoint, and this is an explicitly open-source competition where you publish a public repo. Do not build a submission whose first question is "where did you get this."

6 — Blind tactical changepoint. Out of scope on variance. There is no partial-credit version — either the spikes align with the known managerial changes or you have no video, and you find out on Day 5. A 6-day solo build cannot absorb a binary outcome you don't control.

7 — Pocket life clock. Already exists, plus licence exposure. Pocket-geometry work appears in prior Big Data Bowl submissions, the tracking data is the single most-trodden dataset in this entire space, and its terms restrict redistribution — which collides with "public source code."

8 — Corner-level counterfactual lap. Fake difficulty. FastF1 ships a delta-time utility; the painted-ribbon demo you'd build is roughly a library call plus matplotlib. The only real part is the dynamics-constrained counterfactual, which you cannot validate in six days.

9 — Online stuff-decay trigger. Slop-adjacent. Times-through-the-order and in-outing velocity decline are canonical public-baseball topics with a hundred existing notebooks, and your detector will not calibrate at n≈90 with pitch-mix confounding.

10 — Within-runner pacing collapse. Out of scope. Record linkage with no stable identifier eats two of six days, split-level multi-year results are not cleanly bulk-obtainable, and if the match rate is poor the fallback design is worthless.

11 — Effective-trials deflator. Rubric miss, exactly the kind judges punish. Scores 9 on Analytical Insight and near-zero on Data Presentation — the output is a corrected p-value, and the criterion asks for visualizations and dashboards. There is nothing to look at.

12 — Challenge policy from graded calls. Survives, marginally.

Survivors: 4, 12. I'm also carrying 1 into scoring rather than killing it silently, because its Analytical Insight ceiling is the highest on the list and you deserve to see it scored rather than take my word.

## Pass 2 — Score the survivors

Idea 4 — Back-line synchronisation error

Criterion	Score	Justification
Practical Application	8	Per-defender line discipline is a coaching cue that exists in no public metric; a coach changes something on Monday. Docked 2 because coaches already watch this on film — you're improving measurement, not revealing an unknown.
Analytical Insight	8	Latent line estimation under informative missingness is real statistics, and it validates against recorded officiating decisions — a hard accuracy number. Docked 2 because the underlying model is a robust line fit, not a deep one.
Data Presentation	9	A frozen frame with four short segments and one 2.1 m gap is legible in two seconds to someone who has never opened a tracking dataset. Best demo on the list.
Total	25	

Idea 12 — Challenge policy from graded calls

Criterion	Score	Justification
Practical Application	9	A specified decision rule for a real in-game decision made under ten seconds of pressure, roughly once a game, with no public tool. Strongest of the three here.
Analytical Insight	5	Once you have p(call graded incorrect), the EV calculation is arithmetic. Worse, the core quantity is a proxy — "graded incorrect" is not "would be overturned" — and you cannot close that gap.
Data Presentation	7	The decision widget and the three replays are good; the court-location heat map is generic and will look like six other submissions.
Total	21	

Idea 1 — Commit-point tunneling

Criterion	Score	Justification
Practical Application	6	Sequencing is actionable, but the deliverable is a recommendation table, and the concept is already in the pitching-coach vocabulary.
Analytical Insight	9	Estimating a latent commit time with an explicit identification test is the deepest statistical claim available to you here.
Data Presentation	7	Two 3D trails splitting is striking, but "commit point" needs a sentence of setup before the image means anything — which the brief specifically penalises.
Total	22	
## Pass 3 — Adversarial review of the top two
### Against Idea 4

"You fit a line through four dots. That's the model. Meanwhile offside is adjudicated by a linesman and VAR to the millimetre, so a 2.1 m deviation isn't a discovery — it's a fact visible to anyone watching the broadcast. And your data is a handful of tournaments: a few hundred qualifying events, which means your per-defender rates are estimated on maybe fifteen observations each. You've built a player leaderboard on n=15 and drawn a conclusion about a professional's competence from it. Next."

Answer, partly conceding. The n objection is correct and it kills the leaderboard as a headline. Concede it and restructure: the primary claim becomes per-event and team-level, where n is adequate, with player-level shown only with confidence intervals wide enough to be honest. The fix is available and cheap — measure line integrity on every defensive-phase frame, not only on through-balls, which multiplies the sample by an order of magnitude.

The "anyone can see it" objection I don't concede. Nobody has the counted version. A broadcast viewer sees one instance; the contribution is the rate, across a season, per player, with the camera-visibility bias removed. And the millimetre-precision point actually helps: officiating decisions are recorded in the event data, which gives you free ground truth to validate against — something almost no submission will have.

The "it's just a line fit" objection is fair on its face and must be answered in the video, not in the README. The answer is the censoring model, and it has to be visible.

### Against Idea 12

"You're modelling the wrong event. The league grades whether a call was incorrect; a challenge is overturned or not. Those are different processes with different reviewers and different standards, and your entire expected-value calculation multiplies by a number you cannot estimate from your data. Second, your sample is the last two minutes of close games only, so every error rate you report describes a stratum that covers maybe 3% of calls — and you're recommending a policy for the whole game. Third, I've seen four referee-bias projects today."

Concede, largely. The proxy problem is structural, not a limitation to be caveated. The honest version of this project has to say "we are modelling grading disagreement, not overturn probability," and that sentence, said out loud in a video, deflates the entire pitch. The censoring is statable but the estimand mismatch is not fixable in six days with public data. And the referee-bias adjacency means you fight framing drift the whole way.

## Pass 4 — Commit

Idea 4. Back-line synchronisation error.

## The one-line version

"It measures, frame by frame, whether each defender is holding the line — and tells you which one keeps breaking it."

## The specific problem

Defensive line coordination is a collective act enforced against an individual failure. A defensive coach watches it on film, one clip at a time, and forms a subjective impression: he's a bit slow to push up. There is no counted number anywhere — not in a box score, not in any public metric — for how often a given defender is the one sitting behind his line. So the fullback who is a metre and a half deep on 18% of defensive frames is invisible until the day he plays a striker onside in a 1-0. It costs a club the difference between diagnosing that in September and diagnosing it after the goal.

## Scope boundary

The single thing it does: compute each defender's signed deviation from the fitted back line on every freeze frame in the defensive phase, correct for camera-visibility censoring, and validate the fitted line against recorded offside decisions.

Explicitly not building:

An offside adjudication / VAR tool. Different problem, needs frame-accurate ball-contact timing you do not have. It will be tempting on Day 4. Refuse.
Pitch control, expected threat, or any possession-value surface. Enormous, and a different project wearing this one's clothes.
A general team-tactics dashboard with pressing intensity, buildup shape, and progressive passing. This is the specific way this project dies — one line-integrity chart surrounded by six mediocre generic ones.
## Architecture
StatsBomb open-data JSON (events + 360 freeze frames)
        │
        ▼
[1] Ingest → parquet. Confirm which competitions carry 360.
        │
        ▼
[2] Phase filter: opposition in possession, ball in defensive third/half.
        │
        ▼
[3] Back-line candidate selection: defending-team outfielders,
    rearmost 3-5, GK excluded, from freeze-frame teammate flags.
        │
        ▼
[4] ►► LINE FIT under visible_area censoring ◄◄   ← the hard part lives here
    Robust / mixture fit; latent "in the line" membership per player.
        │
        ├──► [5] Per-defender signed orthogonal residual, metres.
        │
        └──► [6] VALIDATION: on frames with a recorded offside,
                 does the fitted line place the flagged attacker correctly?
                          │
                          ▼
                 [7] Aggregation: per-defender deep-man rate, CIs,
                     conditioned on ball location and marking context.
                          │
                          ▼
                 [8] Output: hero frames + per-player card + team metric.
## The hard technical core

Three stacked problems. Only the second is unusual, and it is the one that earns the Analytical Insight score.

(a) The line is latent, and least squares will not find it. You are fitting a line to four or five positions where one player may be legitimately out of it — stepping to press, tracking a runner. OLS is dominated by exactly that player. Use an M-estimator (Huber or Tukey biweight) or, better, a two-component mixture where the latent component assignment is the quantity of interest: "is this defender in the line, or has he left it?" In pitch coordinates the line is near-vertical, so fit x = a + b·y rather than the reverse, or fit orthogonally via total least squares — getting this wrong produces unstable slopes whenever the line is flat.

(b) The missingness is informative, and this is the whole project. Each 360 frame carries a visible_area polygon; players outside it are simply absent from the frame. A defender is more likely to be outside that polygon when he is deep, because the camera follows the ball. So your missing observations sit systematically on one side of the parameter you're estimating. Fitting on observed players only will bias your line goalward and make everyone look disciplined. Handling: for each frame, test whether the polygon extends behind your candidate line by a margin; where it doesn't, treat the line position as right-censored and either drop the frame under an explicit rule or fit a truncated likelihood. Report the dropped fraction. This is MNAR, you should call it that, and it is the thing that separates you from someone who loaded the same JSON and drew dots.

(c) Attribution requires conditioning, or you rank roles instead of players. Being deep is only a fault when you weren't pulled there. Condition on ball location, whether the defender is the nearest defender to an attacking runner, and time since his last defensive action. Skip this and the aggressive fullback who steps correctly scores identically to the one who is asleep.

Validation is the part that makes this defensible. StatsBomb event data records offside outcomes (both as an event type and as a pass outcome — confirm which is populated in your competitions on Day 1). Each one is a free ground-truth label: an official decided a specific attacker was beyond the line. Take the freeze frame at the preceding pass, fit your line, check the side. That gives you a real accuracy number for a geometric estimate you built without ever encoding the offside rule.

## Build order

Front-loaded so an end-to-end path exists in 24 hours and everything after is improvement.

> **Authority clarification (2026-08-10):** the day-by-day prose below is a
> historical brainstorming schedule, not permission to ship hardcoded analysis,
> add conceded-chance linkage, drop held-out offside validation, or switch to a
> different product. `adr/ADR-0001-python-fastapi-react-toolchain.md` resolves
> the hardcoded-artifact conflict in favor of `AGENTS.md`; the canonical scope
> and non-waivable gates remain those in `AGENTS.md`, `README.md`, and `GOAL.md`.
> A failed kill test is recorded evidence that changes the method within that
> scope; it is not authority to hide the result or silently waive validation.

### Day 1 (today). Pull the open-data repo. Confirm which competitions carry 360 and how many matches that is. Load one match, extract freeze frames, naive OLS line fit, render one frozen frame with the line and residuals drawn. Ugly is fine, hardcoded is fine. You now have a shippable artifact.

### Day 2, morning. Run the riskiest-assumption experiment below. Do not proceed past noon without its answer.

### Day 2, afternoon. Robust/mixture fit replacing OLS. Implement the visible_area coverage test and the frame-inclusion rule.

### Day 3. Scale to all 360 matches. Build the full per-frame deviation table. Run the offside validation at scale and record the number.

### Day 4. Context conditioning. Aggregate to per-defender rates with intervals. Link deviations to conceded chances. Pick your three hero frames — the ones you'll actually show.

### Day 5. Visual layer. This is a build day, not a polish day: the frozen-frame renderer is the product, so it gets a full day.

### Day 6. Video, writeup, screenshots, repo hygiene, submit by early afternoon PT. The deadline is 11:45 PM PT on the 15th; treat 3 PM as the deadline.

## Riskiest assumption, and the experiment

Assumption: the fitted line is accurate enough to reproduce officiating decisions — i.e., that freeze-frame positions plus your estimator place flagged attackers on the correct side of the line. If it can't, every downstream metric is unfounded and the demo is a lie with nice graphics.

The experiment (Day 2 morning, ~3 hours): pull every offside-flagged event across the 360 competitions. For each, take the freeze frame at the preceding pass, fit the line from the defending back four, and check whether the flagged attacker falls beyond it. Report raw accuracy.

Above ~80%: proceed, and that number becomes your video's winning moment.
60-80%: proceed but reframe — the metric measures line shape, not offside adjudication, and you drop the validation from the headline.
Near chance: the idea is dead. You have four days left and enough information to switch to Idea 12, which is why this experiment runs on Day 2 rather than Day 4.

A likely wrinkle to resolve inside the same three hours: the freeze frame attached to an offside event may be captured at the flag, not at the pass. You need the preceding pass's frame. Solve that first or the accuracy number is meaningless.

## The demo — shot by shot

Target 2:00-2:20.

0:00-0:10 — Cold open, no narration. A conceded goal, rendered from tracking positions. Let it play.
0:10-0:22 — Freeze at the pass. Four short line segments snap in through the back four. Three flush, one 2.1 m deeper. The attacker sits onside by exactly that margin. First words spoken: "One defender. Two metres. That's the goal."
0:22-0:38 — The gap. No public metric contains this. Coaches find it on film, one clip at a time, after the fact.
0:38-1:05 — Method, fast and visual. Freeze frames → line fit → then hold on a single frame where a defender is missing entirely because the camera didn't include him. "Deep defenders fall out of frame. If you ignore that, everyone looks disciplined." Show the corrected fit next to the naive one.
1:05-1:25 — THE WINNING MOMENT, hit at 1:10. "We never encoded the offside rule." The validation number fills the screen against N recorded offside decisions. This is the beat where a judge who has watched 200 videos stops scrubbing — a geometric estimate built from nothing reproducing an official's call.
1:25-1:50 — Per-defender line-discipline table with intervals. One named player visibly worse than his teammates. Second hero frame showing him doing it.
1:50-2:10 — The coaching card: for that defender, the specific situations where he breaks the line.
2:10-2:20 — Repo link. Stop talking.
## Rubric map
Practical Application — outputs a per-defender coaching card for a failure mode invisible in every public metric; the deliverable is the card, not a dashboard.
Analytical Insight — latent line estimation with mixture membership, explicit MNAR correction for camera-visibility censoring, and an accuracy number validated against real officiating decisions rather than a held-out split of itself.
Data Presentation — a frozen frame with four lines and a measured gap is understood in two seconds by someone who has never seen tracking data, which is precisely the "audience that would not be as technically sound" bar.
## What would make this lose anyway

The validation comes back at chance. Mitigated only by running it on Day 2. If you let this slip to Day 4 you will ship something you know is unfounded, and that's worse than losing.

Coverage is thinner than expected and per-player n collapses. You put up a leaderboard on fifteen observations per defender and the one judge who reads carefully kills you for it. Pre-commit now: team-level and per-event are the headline, player-level ships with visible intervals or doesn't ship.

The result reads as obvious. This is the real danger and it's the inverse of the demo's strength — the clearer the frozen frame, the more a tired judge thinks well, obviously, he's the deep one. The counter has to be in the video's first thirty seconds: the contribution is the counted, season-scale, bias-corrected version, and the validation number is the proof the measurement is sound. If that framing lands late, the whole thing reads as a nice graphic.

The video is rushed. A $50 prize with 100+ submissions means shallow judging, and shallow judging is won by the video. A worse project with a better-cut two minutes beats you. Day 6 is not a buffer day — it is the day you win or lose, and Day 5 exists so that Day 6 is only editing.
