# Documentation

The product is described where its code is: [the gate](../gate/README.md) and
[the engine](../engine/README.md). The root [README](../README.md) says what is done and what is not.

## Diagrams

| Diagram | What it shows | Used in |
|---|---|---|
| [overview.svg](img/overview.svg) | The two parts, what each stands on, and how the engine meets the gate | root README |
| [request-chain.svg](img/request-chain.svg) | The ten steps every request of the gate goes through, and the refusal of each | gate README |
| [campaign.svg](img/campaign.svg) | A campaign, from a declared target to remediation tickets | engine README |
| [proof.svg](img/proof.svg) | What a check can say: held, failed with its level of proof, or a limit | engine README |
| [measure.svg](img/measure.svg) | How the checks are counted, and what the counts feed | engine README |

The diagrams are drawn by a script, with the standard library only:

```
python3 docs/img/draw.py
```

A diagram is changed in that script, then drawn again. A text that does not fit its box stops the run.

## Decisions

| Record | Decision |
|---|---|
| [ADR 0001](adr/0001-octroi-one-product-on-a-catalogue-of-data.md) | One product, a gate and an engine, on a catalogue written as data |
| [ADR 0002](adr/0002-a-verdict-says-how-well-it-is-proven.md) | A verdict says how well it is proven, and the checks are measured |
