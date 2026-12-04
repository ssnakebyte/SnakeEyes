# Graph usefulness survey (SnakeEyes) - template

Use this with investigators / classmates after they have used the relationship graph on the same scan.
Run the same tasks on a **baseline** (raw list of URLs and artifacts, e.g. the CSV export) and on the **graph**, and compare.

## Tasks (time each one, in seconds)
| # | Task | Baseline time | Graph time | Correct? (Y/N) |
|---|------|---------------|------------|----------------|
| 1 | Which external domain receives the login credentials? | | | |
| 2 | Which pages share the same tracking ID? | | | |
| 3 | Where was the Telegram bot token found, and in which file? | | | |
| 4 | Which artifacts are connected to the target's IP address / certificate? | | | |
| 5 | List every contact channel (email, phone, username) and the page it appeared on. | | | |

## Likert items (1 = strongly disagree ... 5 = strongly agree)
1. The graph made the relationships between artifacts easier to understand than the table.
2. I could see where each artifact came from (provenance) without leaving the graph.
3. The priority colouring/sizing helped me decide what to look at first.
4. The explanation text (why a score was given) was clear and believable.
5. The graph was not overwhelming; filters (priority / node type / edge type) helped.
6. I would use this graph in a real investigation.

## Open questions
- Which relationship or node surprised you most?
- What was missing or confusing?

## How to report
Mean and standard deviation per Likert item, median task-time per condition, and the percentage of correct answers.
