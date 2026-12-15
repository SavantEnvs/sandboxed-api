// Leak detection is off for every fuzz and standalone binary (leaks are not the bug class fuzzed
// here); ASan's memory-safety checks and UBSan stay on and halting.
extern "C" int __lsan_is_turned_off() { return 1; }
