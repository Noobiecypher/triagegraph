Day 1 Learnings:

Setup the basic sample files and the testing the models file, learnt that the "tests/" directory is a whole different world altogether and won't interfere with the actual application's working.

On to day 2 now!


Day 2 Learnings:

dataclass = shortcut for a class that holds data, pydantic does the same but also validates, like a bouncer at a club entrance

random.choices with weights = normal activity gets weight 30 so it shows up more, like real life where most alerts are boring

model_validate in generator = even tho i wrote the templates myself i could have a typo or wrong value, validate catches it

type hints = just labels, python ignores them at runtime, editor uses them to catch mistakes before i run anything


Day 3 Learnings:

The pipe takes output from the left and uses it as input for the right.

Impossible travel could’ve been a VPN, so there are multiple explanations, and the model can’t be certain which one is true.

Day 4 Learnings: 

Tools are run by my code, LLM uses the results

brute_force jumped to critical because the IP was a known C2 server

the tool call log lets you audit it, if the verdict is wrong you can trace exactly where it went wrong, was it bad tool data or did the LLM ignore good data