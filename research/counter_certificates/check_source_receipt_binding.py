"""Exercise the original SDK and signed application on mismatched genuine public inputs."""

from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from check_source_receipt_enrollment import OFFICIAL, source_program
from check_source_receipt_transport import AREA, BIN, decode, digest, record, verify
from ordered_catalog_cold_crossover import unpack


def checked(command, good):
    result = run(command, capture_output=True)
    assert (result.returncode == 0) == good, (command, result.stderr)
    return result.stderr.decode().strip()


def run_checks():
    base = AREA / "sabre464/absence"
    cfg = decode((AREA / "sabre464/public").read_bytes())
    image, other_image = cfg[8], cfg[6]
    stock = unpack((base / "fq-original.wire").read_bytes())[1]
    learned = AREA / "sequence/1/online.encoded"
    sequence = AREA / "sequence"
    original = AREA / "timings/sabre464-absence-fq/original.sdk-input"
    assert original.read_bytes() == stock and image != other_image
    results = {}
    with TemporaryDirectory(dir=AREA) as folder:
        work = Path(folder)
        journal = work / "journal"
        packet = work / "packet"
        damaged = work / "test-input"
        changed_bank = work / "test-bank"
        good_journal = lambda: digest(journal.read_bytes())
        checked([BIN, "verify", "receipt", "stock", image, original, journal], True)
        truth = journal.read_bytes()
        valid_journal = good_journal()
        checked([BIN, "pack", "positions", "words", original, packet], True)
        data = packet.read_bytes()
        for backend in ("playback", "batch"):
            checked([BIN, "verify", "packet", backend, image, packet, journal], True)
            assert good_journal() == valid_journal
        results["wrong approved source image"] = {
            backend: checked([BIN, "verify", "packet", backend, other_image, packet, journal], False)
            for backend in ("playback", "batch")
        }

        def reject_input(name, changed):
            damaged.write_bytes(changed)
            results[name] = {
                backend: checked([BIN, "verify", "packet", backend, image, damaged, journal], False)
                for backend in ("playback", "batch")
            }

        reject_input("absent geometry", data[:20] + b"\x00" + data[21:])
        n = int.from_bytes(data[9:11], "little")
        field_bytes = int.from_bytes(data[16:20], "little")
        assert len(data) > 20 + n + field_bytes >= 24
        end = 20 + n + field_bytes
        digit = (int.from_bytes(data[end-4:end], "little") + 1) % 2013265921
        reject_input("different terminal polynomial tail", data[:end-4] + digit.to_bytes(4, "little") + data[end:])
        reject_input("short receipt serialization", data[:-1])
        reject_input("trailing receipt serialization", data + b"\x00")
        journal_at = data.rindex(truth, end)
        altered = bytes([truth[0] ^ 1]) + truth[1:]
        reject_input("different journal under same proof", data[:journal_at] + altered + data[journal_at+len(truth):])

        correct = source_program(stock)
        other = next(name for name in ("join", "resolve") if name != correct)
        banked = AREA / "timings/sabre464-absence-fq/public.sdk-input"
        results["wrong official control"] = checked(
            [BIN, "verify", "packet", "playback", image, banked, journal, OFFICIAL / (other + ".full")], False)
        results["missing official control"] = checked(
            [BIN, "verify", "packet", "playback", image, banked, journal], False)
        recovered = work / "stock"
        checked([BIN, "unpack-bank", sequence / "0/after.cache", learned, recovered], True)
        assert recovered.read_bytes() == (sequence / "1/receipt").read_bytes()
        results["wrong authenticated sparse-cache token"] = checked(
            [BIN, "unpack-bank", sequence / "1/after.cache", learned, recovered], False)
        bank = (sequence / "0/after.cache").read_bytes()
        changed_bank.write_bytes(bank[:-4] + ((int.from_bytes(bank[-4:], "little") + 1) % 2013265921).to_bytes(4, "little"))
        results["different sparse code bytes"] = checked(
            [BIN, "unpack-bank", changed_bank, learned, recovered], False)

        qs = decode((base / "questions").read_bytes())
        other_questions = decode((AREA / "sabre464/historical-single/questions").read_bytes())
        assert qs[0][2] != other_questions[0][2]
        qs[0][2] = other_questions[0][2]
        wire = (base / "fq-none-positions.wire").read_bytes()
        verify(cfg, qs, "fq", wire, work, integrated=True, accept=False)
        results["same genuine source with unrelated historical raw root"] = "rejected by original application"

    record(AREA / "binding.json", dict(original_journal_sha256=valid_journal, expected_rejections=results))
    print(len(results), "mismatched native and signed application cases rejected")


if __name__ == "__main__":
    run_checks()
