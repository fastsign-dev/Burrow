#include "pool.h"
#include "../ZSign/upstream/common/common.h"
#include <algorithm>
#include <atomic>
#include <memory>
#if defined(__APPLE__)
#include <pthread.h>
#include <pthread/qos.h>
#endif

namespace burrow {

Pool::Pool(unsigned threads)
{
    if (!threads) threads = std::max(2u, std::min(16u, std::thread::hardware_concurrency()));
    for (unsigned i = 0; i < threads; i++) threads_.emplace_back([this] { work(); });
}

void Pool::stop()
{
    { std::lock_guard<std::mutex> g(lock_); stop_ = true; }
    wake_.notify_all();
    for (auto& t : threads_) if (t.joinable()) t.join();
}

void Pool::add(uint64_t priority, std::function<void()> task)
{
    { std::lock_guard<std::mutex> g(lock_); tasks_.push({priority, order_++, std::move(task)}); }
    wake_.notify_one();
}

void Pool::work()
{
    ZLog::Quiet quiet;
#if defined(__APPLE__)
    pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
    std::unique_lock<std::mutex> g(lock_);
    for (;;) {
        wake_.wait(g, [this] { return stop_ || !tasks_.empty(); });
        if (tasks_.empty()) return;
        std::function<void()> run = std::move(const_cast<Task&>(tasks_.top()).run);
        tasks_.pop();
        g.unlock();
        run();
        run = nullptr;
        g.lock();
    }
}

void Pool::each(size_t n, const std::function<void(size_t)>& f, uint64_t priority)
{
    struct Shared {
        std::atomic<size_t> next{0};
        size_t n = 0, done = 0;
        const std::function<void(size_t)>* f = nullptr;
        std::mutex lock;
        std::condition_variable finished;
        void help()
        {
            size_t mine = 0;
            for (size_t i; (i = next.fetch_add(1)) < n; mine++) (*f)(i);
            if (!mine) return;
            std::lock_guard<std::mutex> g(lock);
            done += mine;
            if (done == n) finished.notify_all();
        }
    };
    if (n <= 1) { if (n) f(0); return; }
    auto s = std::make_shared<Shared>();
    s->n = n;
    s->f = &f;
    for (size_t i = 0; i < std::min<size_t>(n - 1, threads_.size()); i++) add(priority, [s] { s->help(); });
    s->help();
    std::unique_lock<std::mutex> g(s->lock);
    s->finished.wait(g, [&] { return s->done == s->n; });
}

} // namespace burrow
