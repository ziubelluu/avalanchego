// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package core

import (
	"testing"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/core/rawdb"
	"github.com/ava-labs/libevm/core/types"
	"github.com/ava-labs/libevm/crypto"
	"github.com/ava-labs/libevm/ethdb"
	"github.com/stretchr/testify/require"

	"github.com/ava-labs/avalanchego/graft/subnet-evm/redact"
	"github.com/ava-labs/avalanchego/graft/subnet-evm/redact/chameleon"
	"github.com/ava-labs/avalanchego/graft/subnet-evm/redact/redactabledeposit"
)

// swapBody replaces only the body stored under [oldLink] and leaves the header
// alone, so the header still shows the root the committee approved.
func swapBody(t *testing.T, db ethdb.Database, oldLink common.Hash, number uint64, txs []*types.Transaction) {
	t.Helper()
	stored := rawdb.ReadBlock(db, oldLink, number)
	require.NotNil(t, stored)
	require.True(t, redact.IsRedacted(stored.Header()))
	rawdb.WriteBody(db, oldLink, number, &types.Body{Transactions: txs, Uncles: stored.Uncles()})
}

// TestInsertRejectsChildWhenOnlyParentBodyTampered: the redaction is approved
// and the header is the approved one, but someone puts the old calldata back in
// the body. The header alone looks fine, so the root must be recomputed.
func TestInsertRejectsChildWhenOnlyParentBodyTampered(t *testing.T) {
	c := setupTipChain(t)
	defer c.bc.Stop()

	c.redactTip(t)
	swapBody(t, c.db, c.tip.Hash(), c.tip.NumberU64(), c.tip.Transactions())
	c.bc.PurgeBlockCaches(c.tip.Hash(), nil)

	err := c.bc.InsertBlock(c.child)
	require.ErrorIs(t, err, errRedactedParentContent)
	require.ErrorIs(t, err, errRedactedBodyMismatch)
}

// TestValidateRejectsRedactedBlockWithOnlyBodyTampered: same thing on a block
// that already has a child, so only the validation of the chain can see it.
func TestValidateRejectsRedactedBlockWithOnlyBodyTampered(t *testing.T) {
	db, gspec, head, target := setupRedactedFirstTxChain(t)
	committee := newTestCommittee(t)
	writeProofIndices(t, db, committee, target, []uint64{0})
	swapBody(t, db, target.Hash(), target.NumberU64(), target.Transactions())

	bc, err := createBlockChain(db, DefaultCacheConfig, gspec, head.Hash())
	require.NoError(t, err)
	defer bc.Stop()
	bc.SetRedactionPolicy(committee.policy(db))

	require.ErrorIs(t, bc.ValidateCanonicalChain(), errRedactedBodyMismatch)
}

// TestInsertRejectsChildWhenOtherTxOfDepositBlockTampered: in a block redacted
// through a deposit the opening is fine, but another transaction of the body
// has been changed. The content verifier only looks at the deposits, the root
// covers the rest.
func TestInsertRejectsChildWhenOtherTxOfDepositBlockTampered(t *testing.T) {
	require := require.New(t)

	hk, tk, err := chameleon.KeyGen()
	require.NoError(err)
	blob := []byte("personal data")
	digest, r, err := chameleon.Hash(hk, blob)
	require.NoError(err)
	id := crypto.Keccak256Hash([]byte("deposit-1"))
	dc := setupDepositChainPendingChild(t, hk.Bytes(), id, blob, r, digest)
	defer dc.bc.Stop()

	committee := newTestCommittee(t)
	dc.bc.SetRedactionPolicy(committee.policy(dc.db))
	dc.bc.SetRedactionContentVerifier(redactabledeposit.VerifyRedactedBlock)

	sp := &redact.StateProposal{
		OriginalHash: dc.block0.Hash(), DepositAddr: dc.depositAddr, ID: id, Digest: digest,
		NewBlobHash: crypto.Keccak256Hash([]byte{}), PChainHeight: 1,
	}
	proof := signStateProof(t, committee.networkID, committee.sourceChainID, sp, committee.byIndex, 0, 1, 2)
	proofBytes, err := proof.Bytes()
	require.NoError(err)
	rPrime, err := chameleon.Forge(tk, blob, r, []byte{}, digest)
	require.NoError(err)
	redactedTx, err := redactabledeposit.RebuildRedactedStoreTx(dc.storeTx, []byte{}, rPrime)
	require.NoError(err)
	newTxs := dc.newTxsWithRedactedStore(redactedTx)
	_, err = dc.bc.RedactStored(dc.block0, newTxs, proofBytes)
	require.NoError(err)

	// Position 0 is the deploy tx, which nobody voted to touch.
	require.NotEqual(dc.storeTx.Hash(), dc.block0.Transactions()[0].Hash())
	deployTx, err := redact.RebuildTxWithData(newTxs[0], []byte("not the original"))
	require.NoError(err)
	swapBody(t, dc.db, dc.block0.Hash(), dc.block0.NumberU64(), []*types.Transaction{deployTx, newTxs[1]})
	dc.bc.PurgeBlockCaches(dc.block0.Hash(), nil)

	err = dc.bc.InsertBlock(dc.block1)
	require.ErrorIs(err, errRedactedParentContent)
	require.ErrorIs(err, errRedactedBodyMismatch)
}
