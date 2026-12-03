### Fixed

- A catalog operation's MCP tool description listed its preconditions as if they held, and `ROADMAP.md`'s M15 exit said a run is refused until its precondition holds, while nothing checks them: the description now says they are declared but not checked yet and asks the agent to confirm them before a person approves the run, and `ROADMAP.md` and `docs/brownfield-design.md` say they are not checked until health on a team's repository exists (#618) (#659)
