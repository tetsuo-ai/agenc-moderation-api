import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Address } from "@solana/kit";
import { groupAccountReads, Recent } from "../src/recent.js";
import { someAddress } from "./fake-network.js";

beforeEach(() => vi.useFakeTimers({ now: 1_800_000_000_000 }));
afterEach(() => vi.useRealTimers());

describe("Recent", () => {
  it("shares one attempt, keeps its value for a while and then asks again", async () => {
    const load = vi.fn(async () => load.mock.calls.length);
    const recent = new Recent<number>(10, 1_000);
    expect(await Promise.all([recent.get("a", load), recent.get("a", load)])).toEqual([1, 1]);
    vi.advanceTimersByTime(999);
    expect(await recent.get("a", load)).toBe(1);
    vi.advanceTimersByTime(1);
    expect(await recent.get("a", load)).toBe(2);
  });

  it("keeps a value as long as the value itself says", async () => {
    const recent = new Recent<boolean>(10, (there) => (there ? 1_000 : 100));
    const load = vi.fn(async () => load.mock.calls.length > 1);
    expect(await recent.get("a", load)).toBe(false);
    vi.advanceTimersByTime(100);
    expect(await recent.get("a", load)).toBe(true);
    vi.advanceTimersByTime(999);
    expect(await recent.get("a", load)).toBe(true);
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("does not keep a failure, unless told for how long", async () => {
    const load = vi.fn(async () => {
      throw new Error(`attempt ${load.mock.calls.length}`);
    });
    const plain = new Recent<never>(10, 1_000);
    await expect(plain.get("a", load)).rejects.toThrow("attempt 1");
    await expect(plain.get("a", load)).rejects.toThrow("attempt 2");
    const patient = new Recent<never>(10, 1_000, 500);
    await expect(patient.get("a", load)).rejects.toThrow("attempt 3");
    vi.advanceTimersByTime(499);
    await expect(patient.get("a", load)).rejects.toThrow("attempt 3");
    vi.advanceTimersByTime(1);
    await expect(patient.get("a", load)).rejects.toThrow("attempt 4");
  });

  it("starts another attempt when one does not settle", async () => {
    const recent = new Recent<string>(10, 1_000, 0, 5_000);
    void recent.get("a", () => new Promise(() => {}));
    vi.advanceTimersByTime(5_000);
    expect(await recent.get("a", async () => "second")).toBe("second");
  });

  it("holds no more than its size and lets the oldest go", async () => {
    const recent = new Recent<number>(2, 1_000);
    for (const [index, key] of ["a", "b", "c"].entries()) await recent.get(key, async () => index);
    expect(await recent.get("b", async () => 9)).toBe(1);
    expect(await recent.get("a", async () => 9)).toBe(9);
  });
});

describe("groupAccountReads", () => {
  function node() {
    const calls: number[] = [];
    const answer = (at: string) => ({ owner: at });
    const rpc = {
      getAccountInfo: (at: string) => ({
        send: async () => (calls.push(1), { context: { slot: 1n }, value: answer(at) }),
      }),
      getMultipleAccounts: (list: string[]) => ({
        send: async () => (calls.push(list.length), { context: { slot: 1n }, value: list.map(answer) }),
      }),
      getSlot: () => "passed on",
    };
    type Rpc = Parameters<typeof groupAccountReads>[0];
    return { calls, rpc: groupAccountReads(rpc as unknown as Rpc) };
  }
  const read = (rpc: ReturnType<typeof node>["rpc"], at: Address) =>
    rpc.getAccountInfo(at, { encoding: "base64" }).send();

  it("gives every read its own account, a hundred in one call", async () => {
    const { calls, rpc } = node();
    const addresses = Array.from({ length: 250 }, (_, n) => someAddress(n));
    const reads = Promise.all(addresses.map((at) => read(rpc, at)));
    await vi.runAllTimersAsync();
    expect((await reads).map(({ value }) => value!.owner)).toEqual(addresses);
    expect(calls).toEqual([100, 100, 50]);
    expect((rpc as unknown as { getSlot: () => string }).getSlot()).toBe("passed on");
  });

  it("makes four calls a second when it is asked without a pause", async () => {
    const { calls, rpc } = node();
    const reads: Promise<unknown>[] = [];
    for (let n = 0; n < 10_000; n += 1) {
      reads.push(read(rpc, someAddress(n)));
      await vi.advanceTimersByTimeAsync(5);
    }
    await vi.runAllTimersAsync();
    await Promise.all(reads);
    // Sixty in reserve, then one every 250 ms for fifty seconds.
    expect(calls.length).toBeLessThanOrEqual(262);
    expect(calls.reduce((sum, count) => sum + count, 0)).toBe(10_000);
  });

  it("refuses further reads when two thousand wait", async () => {
    const { rpc } = node();
    const reads = Array.from({ length: 2_001 }, (_, n) => read(rpc, someAddress(n)));
    await expect(reads[2_000]).rejects.toThrow("Too many account reads are waiting");
    await vi.runAllTimersAsync();
    await Promise.all(reads.slice(0, 2_000));
  });
});
