### Fixed

- The outside watch's URL is called every `everySeconds`, not every second time: Alertmanager's watchdog route had a `repeat_interval` equal to its `group_interval`, so Alertmanager left out every other call and a hosted check with a period and a grace of `everySeconds` reported a healthy stack as down. The next `logging deploy` applies it (#747)
