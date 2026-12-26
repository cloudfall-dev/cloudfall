### Changed

- CI: a new push to a pull request cancels that pull request's older CI run, so runs nobody reads any more stop holding runners; runs on main, and the checks a release or a publish waits for, are never cancelled (#804)
