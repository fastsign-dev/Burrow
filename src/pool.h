// A small thread pool with priorities. Tasks can't wait for each other, or it would lock up.
#pragma once
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

namespace burrow {

class Pool {
public:
    explicit Pool(unsigned threads = 0);
    ~Pool() { stop(); }
    void stop();                                               // finishes what's queued first
    void add(uint64_t priority, std::function<void()> task);   // higher runs first
    // Runs f(0) to f(n-1), this thread included, and returns when they're done. `f` can't wait or throw. Fine to call
    // from a task: if nobody's free it does everything itself.
    void each(size_t n, const std::function<void(size_t)>& f, uint64_t priority = ~0ull);
    unsigned size() const { return (unsigned)threads_.size(); }

private:
    struct Task {
        uint64_t priority, order;
        std::function<void()> run;
        bool operator<(const Task& o) const { return priority != o.priority ? priority < o.priority : order > o.order; }
    };
    void work();
    std::vector<std::thread> threads_;
    std::mutex lock_;
    std::condition_variable wake_;
    std::priority_queue<Task> tasks_;
    uint64_t order_ = 0;
    bool stop_ = false;
};

} // namespace burrow
