import { test } from "node:test";
import assert from "node:assert/strict";
import { parseJsonReply } from "../src/ai.js";

test("parses plain JSON", () => {
    assert.deepEqual(parseJsonReply('{"risk":"HIGH","ip":"203.0.113.7"}'), { risk: "HIGH", ip: "203.0.113.7" });
});

test("parses JSON inside a ```json fence", () => {
    assert.equal(parseJsonReply('```json\n{"risk":"LOW"}\n```').risk, "LOW");
});

test("parses JSON with text around it", () => {
    assert.equal(parseJsonReply('Here is the result:\n{"risk":"MEDIUM"}\nDone.').risk, "MEDIUM");
});

test("throws on a reply with no JSON", () => {
    assert.throws(() => parseJsonReply("I cannot help with that."));
});
