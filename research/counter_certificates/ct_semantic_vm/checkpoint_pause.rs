use risc0_zkvm::{sha::{Digest,Digestible},ExitCode,MaybePruned,ReceiptClaim};

pub fn paused(pre:Digest,post:Digest,journal:&[u8])->ReceiptClaim {
    let mut claim=ReceiptClaim::ok(pre,MaybePruned::Pruned(journal.digest()));
    claim.exit_code=ExitCode::Paused(0);
    claim.post=MaybePruned::Pruned(post);
    claim
}
