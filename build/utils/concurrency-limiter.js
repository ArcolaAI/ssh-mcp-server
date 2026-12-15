import { ToolError } from "./tool-error.js";
/**
 * A counting semaphore with a FIFO queue and a per-waiter timeout.
 *
 * HTTP mode shares one SSH connection per node across every seat, so the
 * number of channels opened on it at once must stay under the node's sshd
 * MaxSessions. A call beyond the limit QUEUES (it does not fail) and is refused
 * only when it has waited queueTimeoutMs without a slot.
 */
export class ConcurrencyLimiter {
    max;
    queueTimeoutMs;
    label;
    active = 0;
    waiters = [];
    constructor(max, queueTimeoutMs, label = "connection") {
        this.max = max;
        this.queueTimeoutMs = queueTimeoutMs;
        this.label = label;
        if (!Number.isSafeInteger(max) || max < 1) {
            throw new Error(`concurrency limit must be a positive integer, got: ${String(max)}`);
        }
        if (!Number.isFinite(queueTimeoutMs) || queueTimeoutMs <= 0) {
            throw new Error(`queue timeout must be a positive number, got: ${String(queueTimeoutMs)}`);
        }
    }
    get inFlight() {
        return this.active;
    }
    get queued() {
        return this.waiters.length;
    }
    async run(fn) {
        await this.acquire();
        try {
            return await fn();
        }
        finally {
            this.release();
        }
    }
    acquire() {
        if (this.active < this.max) {
            this.active += 1;
            return Promise.resolve();
        }
        return new Promise((resolve, reject) => {
            const waiter = {
                resolve,
                reject,
                timer: setTimeout(() => {
                    const index = this.waiters.indexOf(waiter);
                    if (index >= 0) {
                        this.waiters.splice(index, 1);
                    }
                    reject(new ToolError("CONCURRENCY_QUEUE_TIMEOUT", `Waited ${this.queueTimeoutMs}ms for one of ${this.max} concurrent slots on [${this.label}]; try again`, true));
                }, this.queueTimeoutMs),
            };
            this.waiters.push(waiter);
        });
    }
    release() {
        const next = this.waiters.shift();
        if (next) {
            // Hand the slot straight to the next waiter: `active` is unchanged.
            clearTimeout(next.timer);
            next.resolve();
            return;
        }
        this.active -= 1;
    }
}
