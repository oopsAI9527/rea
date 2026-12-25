import type { AnalysisError } from "../../domain/analysisErrorBase.js";
import { readBytesFact } from "../../domain/native/nativeOperationFacts.js";
import { ok, type Result } from "../../domain/result.js";
import type {
  AnalysisExecution,
  AnalysisOperationPort,
} from "../../ports/AnalysisProvider.js";
import { BinaryReader } from "../../domain/binaryContainer.js";
import { isMachOFormat } from "../../domain/binaryTargetTypes.js";
import { executeFact } from "../AnalysisOperationFacts.js";

const CONSTANT_STRING_FLAGS: ReadonlySet<bigint> = new Set([0x7c8n, 0x7d0n]);

const WORD_BYTES: ReadonlyMap<string, 4 | 8> = new Map([
  ["arm64", 8],
  ["x86_64", 8],
  ["arm64_32", 4],
  ["arm", 4],
  ["x86", 4],
]);

export const readCfStringRecord = async (
  analysis: AnalysisOperationPort,
  reference: {
    readonly source: string;
    readonly text: string;
    readonly subject: AnalysisExecution["subject"];
  },
  signal?: AbortSignal,
): Promise<Result<string | null, AnalysisError>> => {
  const { source, subject, text } = reference;
  const word =
    subject === null || subject === undefined || !isMachOFormat(subject.format)
      ? undefined
      : WORD_BYTES.get(subject.architecture ?? "");
  if (word === undefined) return ok(null);
  const record = BigInt(source) - BigInt(word * 2);
  if (record < 0n) return ok(null);
  const address = `0x${record.toString(16)}`;
  const read = await executeFact(
    analysis,
    readBytesFact,
    { address, length: word * 4 },
    signal === undefined ? {} : { signal },
  );
  if (!read.ok) return read;
  if (!read.value.fact.complete) return ok(null);
  const reader = BinaryReader.fromView(
    Buffer.from(read.value.fact.bytes_hex, "hex"),
    true,
    "macho",
  );
  const field = (index: number): bigint =>
    reader.word(index * word, word === 8 ? 64 : 32);
  return ok(
    CONSTANT_STRING_FLAGS.has(field(1)) && field(3) >= BigInt(text.length)
      ? address
      : null,
  );
};
