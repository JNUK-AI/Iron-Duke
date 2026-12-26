#include "ironduke/cas/CasDeduplicator.hpp"
#include "ironduke/cas/CasDigestIndex.hpp"
#include "ironduke/cas/ImmutableExtentPin.hpp"
#include "ironduke/cas/TensorExtentAligner.hpp"
#include "ironduke/cas/TensorSharedWindow.hpp"

#include <gtest/gtest.h>

#include <stdint.h>

namespace {

using ironduke::cas::AlignedExtentPlan;
using ironduke::cas::AlignedTensorPlacement;
using ironduke::cas::AlignStatus;
using ironduke::cas::alignUpToBlockBoundary;
using ironduke::cas::CasDeduplicator;
using ironduke::cas::CasDigestIndex;
using ironduke::cas::CasEntry;
using ironduke::cas::CasEntryWire;
using ironduke::cas::CasIndexStatus;
using ironduke::cas::clientMappedBytes;
using ironduke::cas::computeTensorExtentDigest;
using ironduke::cas::decodeCasEntryWire;
using ironduke::cas::DedupOutcome;
using ironduke::cas::DedupStatus;
using ironduke::cas::encodeCasEntryWire;
using ironduke::cas::exportWindow;
using ironduke::cas::extentsOverlap;
using ironduke::cas::findDigest;
using ironduke::cas::GgufHeaderPrefixWire;
using ironduke::cas::guardInPlaceMutation;
using ironduke::cas::ImmutableExtentPinTable;
using ironduke::cas::ingestChunk;
using ironduke::cas::ingestOptInDigest;
using ironduke::cas::ingestStandardChunk;
using ironduke::cas::insertDigest;
using ironduke::cas::isExtentPinned;
using ironduke::cas::isValidCasExtent;
using ironduke::cas::kCasGenerationMask;
using ironduke::cas::kGgufMagicLe;
using ironduke::cas::kMaxActiveWindows;
using ironduke::cas::kMaxAlignedTensors;
using ironduke::cas::kMaxCasBytes;
using ironduke::cas::kMaxGgufMetadataKvCount;
using ironduke::cas::kMaxPinnedExtents;
using ironduke::cas::kMaxWindowBytes;
using ironduke::cas::kMinCasBytes;
using ironduke::cas::kWindowProtExec;
using ironduke::cas::kWindowProtReadOnly;
using ironduke::cas::kWindowProtWrite;
using ironduke::cas::pinExtent;
using ironduke::cas::PinStatus;
using ironduke::cas::planAlignedTensor;
using ironduke::cas::planGgufTensorLayout;
using ironduke::cas::releaseOptInDigest;
using ironduke::cas::releaseWindow;
using ironduke::cas::removeDigest;
using ironduke::cas::resolveConcurrentWrite;
using ironduke::cas::SharedWindowDesc;
using ironduke::cas::TensorExportRequest;
using ironduke::cas::TensorSliceSpec;
using ironduke::cas::TensorWindowMapper;
using ironduke::cas::unpinExtent;
using ironduke::cas::validateGgufPrefix;
using ironduke::cas::validateWindowRequest;
using ironduke::cas::WindowStatus;
using ironduke::cas::WriteMode;
using ironduke::cas::WriteRedirectResult;
using ironduke::cow::AllocStatus;
using ironduke::cow::ExtentAllocator;
using ironduke::cow::ExtentRange;
using ironduke::cow::freeBlockCount;
using ironduke::cow::initExtentAllocator;
using ironduke::cow::ShadowBlockStore;
using ironduke::cow::ShadowMutationContext;
using ironduke::disk::BlockBuffer;
using ironduke::security::Digest256;
using ironduke::security::hashBytes;

Digest256 makeDigest(uint8_t seed)
{
    Digest256 d { };
    for (size_t i = 0U; i < sizeof(d.bytes); ++i) {
        d.bytes[i] = static_cast<uint8_t>(seed + i);
    }
    return d;
}

void writeLe32(uint8_t* dst, uint32_t value)
{
    for (size_t i = 0U; i < 4U; ++i) {
        dst[i] = static_cast<uint8_t>((value >> (i * 8U)) & 0xFFU);
    }
}

void writeLe64(uint8_t* dst, uint64_t value)
{
    for (size_t i = 0U; i < 8U; ++i) {
        dst[i] = static_cast<uint8_t>((value >> (i * 8U)) & 0xFFULL);
    }
}

TEST(Phase008Unit, CasDigestIndexMapsAndValidatesEntries)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    CasDigestIndex index { };
    index.treeRoot.subvolumeId = 1ULL;

    const Digest256 d1 = makeDigest(0x10U);
    CasEntry entry { d1, { 20ULL, 4ULL }, 16384U };
    ASSERT_TRUE(isValidCasExtent(entry));

    CasEntry badSize { d1, { 20ULL, 1ULL }, 2048U };
    EXPECT_FALSE(isValidCasExtent(badSize));
    CasEntry badOver { d1, { 20ULL, 17ULL }, kMaxCasBytes + 4096U };
    EXPECT_FALSE(isValidCasExtent(badOver));
    CasEntry badAlign { d1, { 20ULL, 2ULL }, 6000U };
    EXPECT_FALSE(isValidCasExtent(badAlign));
    CasEntry badStart { d1, { 2ULL, 1ULL }, kMinCasBytes };
    EXPECT_FALSE(isValidCasExtent(badStart));
    CasEntry badCount { d1, { 20ULL, 2ULL }, kMinCasBytes };
    EXPECT_FALSE(isValidCasExtent(badCount));

    CasEntry missing { };
    EXPECT_EQ(findDigest(index, store, d1, missing), CasIndexStatus::NotFound);
    EXPECT_EQ(insertDigest(index, ctx, badSize), CasIndexStatus::InvalidExtent);
    ShadowMutationContext nullCtx { nullptr, nullptr, 0ULL, 1ULL };
    EXPECT_EQ(insertDigest(index, nullCtx, entry), CasIndexStatus::InvalidExtent);

    EXPECT_EQ(insertDigest(index, ctx, entry), CasIndexStatus::Ok);
    EXPECT_EQ(index.entryCount, 1U);
    EXPECT_EQ(insertDigest(index, ctx, entry), CasIndexStatus::AlreadyIndexed);

    CasEntry found { };
    EXPECT_EQ(findDigest(index, store, d1, found), CasIndexStatus::Ok);
    EXPECT_EQ(found.extent.startBlock, 20ULL);
    EXPECT_EQ(found.extent.blockCount, 4ULL);
    EXPECT_EQ(found.byteLength, 16384U);

    // Same lower 16 B key prefix with modified upper digest byte triggers KeyCollision.
    Digest256 colliding = d1;
    colliding.bytes[31] ^= 0xFFU;
    for (size_t i = 0U; i < 16U; ++i) {
        EXPECT_EQ(d1.bytes[i], colliding.bytes[i]);
    }
    EXPECT_EQ(findDigest(index, store, colliding, found), CasIndexStatus::KeyCollision);
    EXPECT_EQ(insertDigest(index, ctx, CasEntry { colliding, { 24ULL, 4ULL }, 16384U }), CasIndexStatus::KeyCollision);

    // Round-trip 56 B wire codec and reject corrupt payloads.
    CasEntryWire wire { };
    encodeCasEntryWire(entry, wire);
    CasEntry decoded { };
    EXPECT_EQ(decodeCasEntryWire(wire, decoded), CasIndexStatus::Ok);
    EXPECT_EQ(decoded.extent.startBlock, 20ULL);
    EXPECT_EQ(decoded.byteLength, 16384U);

    CasEntryWire badWire = wire;
    writeLe64(badWire.bytes + 48U, kMaxCasBytes + 4096ULL);
    EXPECT_EQ(decodeCasEntryWire(badWire, decoded), CasIndexStatus::CorruptWire);
    badWire = wire;
    writeLe64(badWire.bytes + 40U, 99ULL);
    EXPECT_EQ(decodeCasEntryWire(badWire, decoded), CasIndexStatus::CorruptWire);

    // Force tree error when generation guard fails.
    ShadowMutationContext badGenCtx { &store, &alloc, 5ULL, 2ULL };
    EXPECT_EQ(insertDigest(index, badGenCtx, CasEntry { makeDigest(0x55U), { 28ULL, 1ULL }, 4096U }),
        CasIndexStatus::TreeFailure);
}

TEST(Phase008Unit, CasDeduplicatorSharesOptInAndHandlesErrors)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    CasDeduplicator dedup { };
    dedup.index.treeRoot.subvolumeId = 1ULL;

    uint8_t payload[8192] { };
    payload[0]    = 0xABU;
    payload[4096] = 0xCDU;

    DedupOutcome bad = ingestChunk(dedup, ctx, WriteMode::Standard, nullptr, 4096U);
    EXPECT_EQ(bad.status, DedupStatus::InvalidChunk);
    bad = ingestChunk(dedup, ctx, WriteMode::CasOptIn, payload, 1024U);
    EXPECT_EQ(bad.status, DedupStatus::InvalidChunk);

    DedupOutcome stdBad { };
    EXPECT_EQ(ingestStandardChunk(dedup, alloc, 500U, stdBad), DedupStatus::InvalidChunk);

    DedupOutcome optBad { };
    ShadowMutationContext nullCtx { nullptr, nullptr, 0ULL, 1ULL };
    EXPECT_EQ(ingestOptInDigest(dedup, nullCtx, makeDigest(1U), 4096U, optBad), DedupStatus::InvalidChunk);

    const DedupOutcome first = ingestChunk(dedup, ctx, WriteMode::CasOptIn, payload, sizeof(payload));
    ASSERT_EQ(first.status, DedupStatus::Ok);
    EXPECT_TRUE(first.indexConsulted);
    EXPECT_FALSE(first.deduplicated);

    const DedupOutcome second = ingestChunk(dedup, ctx, WriteMode::CasOptIn, payload, sizeof(payload));
    ASSERT_EQ(second.status, DedupStatus::Ok);
    EXPECT_TRUE(second.indexConsulted);
    EXPECT_TRUE(second.deduplicated);
    EXPECT_EQ(second.extent.startBlock, first.extent.startBlock);
    EXPECT_EQ(dedup.hitCount, 1ULL);
    EXPECT_EQ(dedup.savedBlocks, 2ULL);

    // Exhaust refcount to verify RefOverflow handling.
    for (size_t i = 0U; i < alloc.entryCount; ++i) {
        if (alloc.entries[i].range.startBlock == first.extent.startBlock) {
            alloc.entries[i].refCount = UINT64_MAX;
        }
    }
    const DedupOutcome overflow = ingestChunk(dedup, ctx, WriteMode::CasOptIn, payload, sizeof(payload));
    EXPECT_EQ(overflow.status, DedupStatus::RefOverflow);

    // Colliding digest prefix fails with IndexFailure.
    Digest256 colliding = first.digest;
    colliding.bytes[31] ^= 0x01U;
    DedupOutcome colOut { };
    EXPECT_EQ(ingestOptInDigest(dedup, ctx, colliding, sizeof(payload), colOut), DedupStatus::IndexFailure);

    // Tiny allocator triggers OutOfSpace for both standard and opt-in ingestion.
    ExtentAllocator tinyAlloc { };
    ASSERT_EQ(initExtentAllocator(tinyAlloc, 21ULL, 0ULL), AllocStatus::Ok);
    DedupOutcome tinyOut { };
    EXPECT_EQ(ingestStandardChunk(dedup, tinyAlloc, 8192U, tinyOut), DedupStatus::OutOfSpace);
    ShadowMutationContext tinyCtx { &store, &tinyAlloc, 0ULL, 1ULL };
    EXPECT_EQ(ingestOptInDigest(dedup, tinyCtx, makeDigest(0x77U), 8192U, tinyOut), DedupStatus::OutOfSpace);
}

TEST(Phase008Unit, TensorExtentAlignerValidatesGgufAndAlignsOffsets)
{
    uint64_t aligned = 0ULL;
    EXPECT_TRUE(alignUpToBlockBoundary(0ULL, aligned));
    EXPECT_EQ(aligned, 0ULL);
    EXPECT_TRUE(alignUpToBlockBoundary(1ULL, aligned));
    EXPECT_EQ(aligned, 4096ULL);
    EXPECT_TRUE(alignUpToBlockBoundary(4096ULL, aligned));
    EXPECT_EQ(aligned, 4096ULL);
    EXPECT_FALSE(alignUpToBlockBoundary(UINT64_MAX, aligned));

    GgufHeaderPrefixWire wire { };
    writeLe32(wire.bytes + 0U, kGgufMagicLe);
    writeLe32(wire.bytes + 4U, 3U);
    writeLe64(wire.bytes + 8U, 4ULL);
    writeLe64(wire.bytes + 16U, 12ULL);
    uint64_t tensorCount = 0ULL;
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount), AlignStatus::Ok);
    EXPECT_EQ(tensorCount, 4ULL);

    writeLe32(wire.bytes + 4U, 1U);
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount), AlignStatus::InvalidHeader);
    writeLe32(wire.bytes + 4U, 2U);
    writeLe64(wire.bytes + 8U, kMaxAlignedTensors + 1ULL);
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount), AlignStatus::TooManyTensors);
    writeLe32(wire.bytes + 0U, 0x12345678U);
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount), AlignStatus::InvalidHeader);

    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    AlignedExtentPlan plan { };
    EXPECT_EQ(planGgufTensorLayout(0ULL, nullptr, 0U, alloc, plan), AlignStatus::InvalidHeader);
    EXPECT_EQ(planGgufTensorLayout(128ULL, nullptr, 1U, alloc, plan), AlignStatus::InvalidHeader);
    const TensorSliceSpec dummySpec[1] = { { 1ULL, 0ULL, 4096ULL } };
    EXPECT_EQ(
        planGgufTensorLayout(128ULL, dummySpec, kMaxAlignedTensors + 1U, alloc, plan), AlignStatus::TooManyTensors);

    const TensorSliceSpec badZero[1] = { { 1ULL, 0ULL, 0ULL } };
    EXPECT_EQ(planGgufTensorLayout(128ULL, badZero, 1U, alloc, plan), AlignStatus::EmptyTensor);

    const TensorSliceSpec badOverflow[1] = { { 1ULL, UINT64_MAX, 4096ULL } };
    EXPECT_EQ(planGgufTensorLayout(128ULL, badOverflow, 1U, alloc, plan), AlignStatus::Overflow);

    const TensorSliceSpec badSum[1] = { { 1ULL, 100ULL, UINT64_MAX - 10ULL } };
    EXPECT_EQ(planGgufTensorLayout(128ULL, badSum, 1U, alloc, plan), AlignStatus::Overflow);

    const TensorSliceSpec specs[3] = {
        { 10ULL, 128ULL, 3000ULL },
        { 20ULL, 9000ULL, 5000ULL },
        { 30ULL, 0ULL, 8192ULL },
    };
    EXPECT_EQ(planGgufTensorLayout(128ULL, specs, 3U, alloc, plan), AlignStatus::Ok);
    ASSERT_EQ(plan.tensorCount, 3U);
    EXPECT_EQ(plan.dataSectionOffset, 4096ULL);
    for (size_t i = 0U; i < plan.tensorCount; ++i) {
        EXPECT_EQ(plan.placements[i].alignedFileOffset % 4096ULL, 0ULL);
    }
    EXPECT_EQ(plan.placements[1].alignedFileOffset, 12288ULL);

    AlignedTensorPlacement single { };
    EXPECT_EQ(planAlignedTensor(0ULL, badZero[0], alloc, single), AlignStatus::EmptyTensor);
    EXPECT_EQ(planAlignedTensor(0ULL, badOverflow[0], alloc, single), AlignStatus::Overflow);
    const TensorSliceSpec huge[1] = { { 99ULL, 0ULL, 4096ULL * 4096ULL } };
    const uint64_t beforeFree     = freeBlockCount(alloc);
    EXPECT_EQ(planGgufTensorLayout(64ULL, huge, 1U, alloc, plan), AlignStatus::OutOfSpace);
    EXPECT_EQ(freeBlockCount(alloc), beforeFree);
}

TEST(Phase008Unit, ImmutableExtentPinTracksOverlapAndLimits)
{
    ImmutableExtentPinTable pins { };
    EXPECT_FALSE(extentsOverlap({ 18ULL, 0ULL }, { 18ULL, 2ULL }));
    EXPECT_FALSE(extentsOverlap({ UINT64_MAX, 4ULL }, { 18ULL, 2ULL }));
    EXPECT_TRUE(extentsOverlap({ 18ULL, 4ULL }, { 21ULL, 2ULL }));
    EXPECT_FALSE(extentsOverlap({ 18ULL, 4ULL }, { 22ULL, 2ULL }));

    EXPECT_EQ(pinExtent(pins, 0ULL, { 18ULL, 2ULL }), PinStatus::InvalidExtent);
    EXPECT_EQ(pinExtent(pins, 1ULL, { 4ULL, 2ULL }), PinStatus::InvalidExtent);
    EXPECT_EQ(pinExtent(pins, 1ULL, { 18ULL, 0ULL }), PinStatus::InvalidExtent);
    EXPECT_EQ(pinExtent(pins, 1ULL, { UINT64_MAX, 2ULL }), PinStatus::InvalidExtent);

    const ExtentRange ext { 18ULL, 4ULL };
    EXPECT_EQ(pinExtent(pins, 1ULL, ext), PinStatus::Ok);
    EXPECT_EQ(pinExtent(pins, 1ULL, ext), PinStatus::Ok);
    EXPECT_TRUE(isExtentPinned(pins, 1ULL, { 20ULL, 1ULL }));
    EXPECT_FALSE(isExtentPinned(pins, 0ULL, ext));
    // Physical extent pins protect overlapping blocks across all subvolumes.
    EXPECT_TRUE(isExtentPinned(pins, 2ULL, ext));
    EXPECT_EQ(guardInPlaceMutation(pins, 2ULL, ext), PinStatus::InPlaceDenied);
    EXPECT_EQ(unpinExtent(pins, 2ULL, ext), PinStatus::NotPinned);
    ExtentAllocator crossAlloc { };
    ASSERT_EQ(initExtentAllocator(crossAlloc, 32ULL, 0ULL), AllocStatus::Ok);
    ExtentRange reserved { };
    ASSERT_EQ(allocateExtent(crossAlloc, ext.blockCount, reserved), AllocStatus::Ok);
    ASSERT_EQ(reserved.startBlock, ext.startBlock);
    WriteRedirectResult crossRes { };
    ASSERT_EQ(resolveConcurrentWrite(pins, crossAlloc, 2ULL, ext, crossRes), PinStatus::Ok);
    EXPECT_TRUE(crossRes.redirectedToShadow);
    EXPECT_NE(crossRes.targetExtent.startBlock, ext.startBlock);

    EXPECT_EQ(unpinExtent(pins, 0ULL, ext), PinStatus::InvalidExtent);
    EXPECT_EQ(unpinExtent(pins, 1ULL, { 40ULL, 2ULL }), PinStatus::NotPinned);
    EXPECT_EQ(unpinExtent(pins, 1ULL, ext), PinStatus::Ok);
    EXPECT_TRUE(isExtentPinned(pins, 1ULL, ext));
    EXPECT_EQ(unpinExtent(pins, 1ULL, ext), PinStatus::Ok);
    EXPECT_FALSE(isExtentPinned(pins, 1ULL, ext));

    // Pin overflow check.
    ASSERT_EQ(pinExtent(pins, 1ULL, ext), PinStatus::Ok);
    pins.records[0].pinCount = UINT32_MAX;
    EXPECT_EQ(pinExtent(pins, 1ULL, ext), PinStatus::PinOverflow);
    pins.records[0].pinCount = 1U;
    ASSERT_EQ(unpinExtent(pins, 1ULL, ext), PinStatus::Ok);

    // Fill all slots to verify TableFull.
    for (size_t i = 0U; i < kMaxPinnedExtents; ++i) {
        ASSERT_EQ(pinExtent(pins, 1ULL, { 18ULL + static_cast<uint64_t>(i), 1ULL }), PinStatus::Ok);
    }
    EXPECT_EQ(pinExtent(pins, 1ULL, { 200ULL, 1ULL }), PinStatus::TableFull);

    // Guard in-place validation.
    EXPECT_EQ(guardInPlaceMutation(pins, 0ULL, ext), PinStatus::InvalidExtent);
    EXPECT_EQ(guardInPlaceMutation(pins, 1ULL, ext), PinStatus::InPlaceDenied);
    EXPECT_EQ(guardInPlaceMutation(pins, 1ULL, { 200ULL, 1ULL }), PinStatus::Ok);

    // Write redirect edge cases.
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 32ULL, 0ULL), AllocStatus::Ok);
    WriteRedirectResult res { };
    EXPECT_EQ(resolveConcurrentWrite(pins, alloc, 0ULL, ext, res), PinStatus::InvalidExtent);
    EXPECT_EQ(resolveConcurrentWrite(pins, alloc, 1ULL, { UINT64_MAX, 2ULL }, res), PinStatus::InvalidExtent);
    EXPECT_EQ(resolveConcurrentWrite(pins, alloc, 1ULL, { 200ULL, 2ULL }, res), PinStatus::Ok);
    EXPECT_FALSE(res.redirectedToShadow);
    EXPECT_EQ(resolveConcurrentWrite(pins, alloc, 1ULL, { 18ULL, 20ULL }, res), PinStatus::OutOfSpace);
}

TEST(Phase008Unit, TensorSharedWindowValidatesQuotasAndDigests)
{
    BlockBuffer blocks[2] { };
    blocks[0].bytes[0]      = 0x11U;
    blocks[1].bytes[0]      = 0x22U;
    const Digest256 zeroDig = computeTensorExtentDigest(nullptr, 1U, 1ULL, 18ULL, 1ULL);
    EXPECT_EQ(zeroDig.bytes[0], 0U);
    const Digest256 singleDig = computeTensorExtentDigest(blocks, 1U, 1ULL, 18ULL, 1ULL);
    const Digest256 pairDig   = computeTensorExtentDigest(blocks, 2U, 1ULL, 18ULL, 1ULL);
    EXPECT_NE(singleDig.bytes[0], pairDig.bytes[0]);

    TensorExportRequest req { };
    req.clientId                      = 7ULL;
    req.subvolumeId                   = 1ULL;
    req.alignedFileOffset             = 4096ULL;
    req.extent                        = { 18ULL, 2ULL };
    req.byteLength                    = 8192U;
    req.requestedProtFlags            = kWindowProtReadOnly;
    req.expectedParent.identity       = { 1ULL, 18ULL, 1ULL };
    req.expectedParent.expectedDigest = pairDig;
    req.observedDigest                = pairDig;
    req.observedGeneration            = 1ULL;
    EXPECT_EQ(validateWindowRequest(req), WindowStatus::Ok);

    TensorExportRequest bad = req;
    bad.clientId            = 0ULL;
    EXPECT_EQ(validateWindowRequest(bad), WindowStatus::InvalidArgs);
    bad                    = req;
    bad.requestedProtFlags = kWindowProtReadOnly | kWindowProtWrite;
    EXPECT_EQ(validateWindowRequest(bad), WindowStatus::WxViolation);
    bad            = req;
    bad.byteLength = kMaxWindowBytes + 1U;
    EXPECT_EQ(validateWindowRequest(bad), WindowStatus::SizeExceeded);
    bad                   = req;
    bad.alignedFileOffset = 100ULL;
    EXPECT_EQ(validateWindowRequest(bad), WindowStatus::UnalignedExtent);
    bad                   = req;
    bad.extent.blockCount = 3ULL;
    EXPECT_EQ(validateWindowRequest(bad), WindowStatus::InvalidArgs);

    TensorWindowMapper mapper { };
    mapper.maxWindowsPerClient = 1U;
    ImmutableExtentPinTable pins { };
    SharedWindowDesc win { };
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::Ok);
    EXPECT_EQ(win.protFlags, kWindowProtReadOnly);
    EXPECT_EQ(win.pageCount, 2U);
    size_t count = 0U;
    EXPECT_EQ(clientMappedBytes(mapper, 7ULL, count), 8192ULL);
    EXPECT_EQ(count, 1U);

    // Second window for same client exceeds quota.
    SharedWindowDesc win2 { };
    EXPECT_EQ(exportWindow(mapper, pins, req, win2), WindowStatus::QuotaExceeded);
    EXPECT_EQ(releaseWindow(mapper, pins, 0ULL), WindowStatus::NotFound);
    EXPECT_EQ(releaseWindow(mapper, pins, 999ULL), WindowStatus::NotFound);
    EXPECT_EQ(releaseWindow(mapper, pins, win.windowId), WindowStatus::Ok);
    EXPECT_FALSE(isExtentPinned(pins, 1ULL, req.extent));

    // TableFull check across kMaxActiveWindows.
    mapper.maxWindowsPerClient = kMaxActiveWindows + 2U;
    mapper.maxBytesPerClient   = 100000000ULL;
    mapper.maxTotalMappedBytes = 100000000ULL;
    for (size_t i = 0U; i < kMaxActiveWindows; ++i) {
        ASSERT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::Ok);
    }
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::TableFull);

    // PinFailed when pin table is full.
    ASSERT_EQ(releaseWindow(mapper, pins, mapper.windows[0].windowId), WindowStatus::Ok);
    ImmutableExtentPinTable fullPins { };
    for (size_t i = 0U; i < kMaxPinnedExtents; ++i) {
        ASSERT_EQ(pinExtent(fullPins, 2ULL, { 18ULL + static_cast<uint64_t>(i), 1ULL }), PinStatus::Ok);
    }
    EXPECT_EQ(exportWindow(mapper, fullPins, req, win), WindowStatus::PinFailed);
}

TEST(Phase008Integration, DedupAlignVerifyAndExportTensorWindow)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    CasDeduplicator dedup { };
    dedup.index.treeRoot.subvolumeId = 1ULL;

    uint8_t shard[16384] { };
    for (size_t i = 0U; i < sizeof(shard); ++i) {
        shard[i] = static_cast<uint8_t>((i * 7U) & 0xFFU);
    }
    const DedupOutcome a = ingestChunk(dedup, ctx, WriteMode::CasOptIn, shard, sizeof(shard));
    const DedupOutcome b = ingestChunk(dedup, ctx, WriteMode::CasOptIn, shard, sizeof(shard));
    ASSERT_EQ(a.status, DedupStatus::Ok);
    ASSERT_EQ(b.status, DedupStatus::Ok);
    EXPECT_TRUE(b.deduplicated);
    EXPECT_EQ(a.extent.startBlock, b.extent.startBlock);
    EXPECT_EQ(dedup.savedBlocks, 4ULL);

    const TensorSliceSpec specs[1] = { { 1ULL, 99ULL, sizeof(shard) } };
    AlignedExtentPlan plan { };
    ASSERT_EQ(planGgufTensorLayout(99ULL, specs, 1U, alloc, plan), AlignStatus::Ok);
    EXPECT_EQ(plan.placements[0].alignedFileOffset, 4096ULL);

    BlockBuffer pages[4] { };
    for (size_t p = 0U; p < 4U; ++p) {
        pages[p].bytes[0] = static_cast<uint8_t>(p + 1U);
    }
    const Digest256 merkleRoot
        = computeTensorExtentDigest(pages, 4U, 1ULL, plan.placements[0].physicalExtent.startBlock, 1ULL);
    TensorWindowMapper mapper { };
    ImmutableExtentPinTable pins { };
    TensorExportRequest req { };
    req.clientId                      = 42ULL;
    req.subvolumeId                   = 1ULL;
    req.alignedFileOffset             = plan.placements[0].alignedFileOffset;
    req.extent                        = plan.placements[0].physicalExtent;
    req.byteLength                    = sizeof(shard);
    req.requestedProtFlags            = kWindowProtReadOnly;
    req.expectedParent.identity       = { 1ULL, req.extent.startBlock, 1ULL };
    req.expectedParent.expectedDigest = merkleRoot;
    req.observedDigest                = merkleRoot;
    req.observedGeneration            = 1ULL;
    SharedWindowDesc win { };
    ASSERT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::Ok);
    EXPECT_TRUE(isExtentPinned(pins, 1ULL, req.extent));
    EXPECT_EQ(win.byteLength, sizeof(shard));
    EXPECT_EQ(releaseWindow(mapper, pins, win.windowId), WindowStatus::Ok);
}

TEST(Phase008Perf, StandardWritesBypassCasIndexCompletely)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 512ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    ShadowMutationContext ctx { &store, &alloc, 0ULL, 1ULL };
    CasDeduplicator dedup { };
    uint8_t logChunk[4096] { };
    for (size_t i = 0U; i < 64U; ++i) {
        logChunk[0]            = static_cast<uint8_t>(i);
        const DedupOutcome out = ingestChunk(dedup, ctx, WriteMode::Standard, logChunk, sizeof(logChunk));
        ASSERT_EQ(out.status, DedupStatus::Ok);
        EXPECT_FALSE(out.indexConsulted);
        EXPECT_FALSE(out.deduplicated);
    }
    EXPECT_EQ(dedup.lookupCount, 0ULL);
    EXPECT_EQ(dedup.bypassCount, 64ULL);
}

TEST(Phase008Security, RejectsWritableExecutableAndTamperedWindows)
{
    TensorWindowMapper mapper { };
    ImmutableExtentPinTable pins { };
    const Digest256 good = hashBytes(nullptr, 0U);
    Digest256 tampered   = good;
    tampered.bytes[0] ^= 0xAAU;

    TensorExportRequest req { };
    req.clientId                      = 9ULL;
    req.subvolumeId                   = 1ULL;
    req.alignedFileOffset             = 4096ULL;
    req.extent                        = { 18ULL, 1ULL };
    req.byteLength                    = 4096U;
    req.expectedParent.identity       = { 1ULL, 18ULL, 1ULL };
    req.expectedParent.expectedDigest = good;
    req.observedDigest                = good;
    req.observedGeneration            = 1ULL;
    SharedWindowDesc win { };

    req.requestedProtFlags = kWindowProtWrite;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::WxViolation);
    req.requestedProtFlags = kWindowProtExec;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::WxViolation);
    req.requestedProtFlags = kWindowProtReadOnly | kWindowProtExec;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::WxViolation);
    req.requestedProtFlags = 0U;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::WxViolation);

    req.requestedProtFlags = kWindowProtReadOnly;
    req.observedDigest     = tampered;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::MerkleFailed);
    EXPECT_FALSE(isExtentPinned(pins, 1ULL, req.extent));
    EXPECT_EQ(mapper.activeWindowCount, 0U);
}

TEST(Phase008Fault, ConcurrentWriteRedirectsPinnedTensorToShadowBlocks)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ExtentRange tensorExtent { };
    ASSERT_EQ(ironduke::cow::allocateExtent(alloc, 4ULL, tensorExtent), AllocStatus::Ok);

    TensorWindowMapper mapper { };
    ImmutableExtentPinTable pins { };
    const Digest256 digest = makeDigest(0x33U);
    TensorExportRequest req { };
    req.clientId                      = 5ULL;
    req.subvolumeId                   = 1ULL;
    req.alignedFileOffset             = 4096ULL;
    req.extent                        = tensorExtent;
    req.byteLength                    = 16384U;
    req.requestedProtFlags            = kWindowProtReadOnly;
    req.expectedParent.identity       = { 1ULL, tensorExtent.startBlock, 1ULL };
    req.expectedParent.expectedDigest = digest;
    req.observedDigest                = digest;
    req.observedGeneration            = 1ULL;
    SharedWindowDesc win { };
    ASSERT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::Ok);

    EXPECT_EQ(guardInPlaceMutation(pins, 1ULL, tensorExtent), PinStatus::InPlaceDenied);
    WriteRedirectResult redir { };
    ASSERT_EQ(resolveConcurrentWrite(pins, alloc, 1ULL, tensorExtent, redir), PinStatus::Ok);
    EXPECT_TRUE(redir.redirectedToShadow);
    EXPECT_FALSE(extentsOverlap(tensorExtent, redir.targetExtent));
    EXPECT_EQ(redir.targetExtent.blockCount, tensorExtent.blockCount);
    EXPECT_TRUE(isExtentPinned(pins, 1ULL, tensorExtent));

    ASSERT_EQ(releaseWindow(mapper, pins, win.windowId), WindowStatus::Ok);
    EXPECT_FALSE(isExtentPinned(pins, 1ULL, tensorExtent));
    EXPECT_EQ(guardInPlaceMutation(pins, 1ULL, tensorExtent), PinStatus::Ok);
}

TEST(Phase008Unit, StageR2cCasIndexGenerationRemoveDedupRollbackAndRelease)
{
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore store { };
    const uint64_t highGen = 0x00000123456789ABULL;
    ShadowMutationContext ctx { &store, &alloc, 0ULL, highGen };
    CasDigestIndex index { };
    index.treeRoot.subvolumeId = 1ULL;

    const Digest256 d1 = makeDigest(0x21U);
    EXPECT_EQ(insertDigest(index, ctx, CasEntry { d1, { 20ULL, 2ULL }, 8192U }), CasIndexStatus::Ok);
    CasEntry found { };
    ASSERT_EQ(findDigest(index, store, d1, found), CasIndexStatus::Ok);
    EXPECT_EQ(found.generation, highGen);
    EXPECT_EQ(found.extent.blockCount, 2ULL);
    EXPECT_EQ(found.byteLength, 8192U);

    // Reject out-of-range generation (> 59 bits).
    ShadowMutationContext hugeGenCtx { &store, &alloc, 0ULL, kCasGenerationMask + 1ULL };
    EXPECT_EQ(insertDigest(index, hugeGenCtx, CasEntry { makeDigest(0x22U), { 22ULL, 1ULL }, 4096U }),
        CasIndexStatus::InvalidExtent);

    // removeDigest guards null context, NotFound, KeyCollision, and removes exact match.
    ShadowMutationContext nullCtx { nullptr, nullptr, 0ULL, 1ULL };
    EXPECT_EQ(removeDigest(index, nullCtx, d1), CasIndexStatus::InvalidExtent);
    EXPECT_EQ(removeDigest(index, ctx, makeDigest(0x99U)), CasIndexStatus::NotFound);
    Digest256 colliding = d1;
    colliding.bytes[31] ^= 0x5AU;
    EXPECT_EQ(removeDigest(index, ctx, colliding), CasIndexStatus::KeyCollision);
    EXPECT_EQ(index.entryCount, 1U);
    ShadowMutationContext badGenCtx { &store, &alloc, highGen + 5ULL, highGen + 1ULL };
    EXPECT_EQ(removeDigest(index, badGenCtx, d1), CasIndexStatus::TreeFailure);

    ctx.committedGeneration = highGen;
    ctx.nextGeneration      = highGen + 1ULL;
    EXPECT_EQ(removeDigest(index, ctx, d1), CasIndexStatus::Ok);
    EXPECT_EQ(index.entryCount, 0U);
    EXPECT_EQ(findDigest(index, store, d1, found), CasIndexStatus::NotFound);

    // CasDeduplicator rolls back allocated extent on insertDigest failure and releases on last ref.
    ExtentAllocator dAlloc { };
    ASSERT_EQ(initExtentAllocator(dAlloc, 256ULL, 0ULL), AllocStatus::Ok);
    ShadowBlockStore dStore { };
    ShadowMutationContext dCtx { &dStore, &dAlloc, 0ULL, 1ULL };
    CasDeduplicator dedup { };
    dedup.index.treeRoot.subvolumeId = 1ULL;

    uint8_t chunk[8192] { };
    chunk[0]               = 0x55U;
    const DedupOutcome ok1 = ingestChunk(dedup, dCtx, WriteMode::CasOptIn, chunk, sizeof(chunk));
    const DedupOutcome ok2 = ingestChunk(dedup, dCtx, WriteMode::CasOptIn, chunk, sizeof(chunk));
    ASSERT_EQ(ok1.status, DedupStatus::Ok);
    ASSERT_EQ(ok2.status, DedupStatus::Ok);
    EXPECT_TRUE(ok2.deduplicated);

    // Force insertDigest failure via invalid committed generation -> zero leaked blocks.
    const uint64_t freeBefore = freeBlockCount(dAlloc);
    ShadowMutationContext failCtx { &dStore, &dAlloc, 10ULL, 2ULL };
    DedupOutcome failOut { };
    EXPECT_EQ(ingestOptInDigest(dedup, failCtx, makeDigest(0x70U), 8192U, failOut), DedupStatus::IndexFailure);
    EXPECT_EQ(freeBlockCount(dAlloc), freeBefore);

    // Release first ref keeps entry indexed; release last ref removes entry from index.
    EXPECT_EQ(releaseOptInDigest(dedup, dCtx, makeDigest(0xFEU), 2ULL), DedupStatus::IndexFailure);
    EXPECT_EQ(releaseOptInDigest(dedup, dCtx, ok1.digest, 0ULL), DedupStatus::InvalidChunk);
    ASSERT_EQ(releaseOptInDigest(dedup, dCtx, ok1.digest, 2ULL), DedupStatus::Ok);
    EXPECT_EQ(findDigest(dedup.index, dStore, ok1.digest, found), CasIndexStatus::Ok);
    dCtx.committedGeneration = 1ULL;
    dCtx.nextGeneration      = 2ULL;
    ASSERT_EQ(releaseOptInDigest(dedup, dCtx, ok1.digest, 2ULL), DedupStatus::Ok);
    EXPECT_EQ(findDigest(dedup.index, dStore, ok1.digest, found), CasIndexStatus::NotFound);
}

TEST(Phase008Unit, StageR2cGgufMetadataValidationAndFragmentedRollback)
{
    GgufHeaderPrefixWire wire { };
    writeLe32(wire.bytes + 0U, kGgufMagicLe);
    writeLe32(wire.bytes + 4U, 3U);
    writeLe64(wire.bytes + 8U, 2ULL);
    writeLe64(wire.bytes + 16U, 42ULL);
    uint64_t tensorCount = 0ULL;
    uint64_t kvCount     = 0ULL;
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount, &kvCount), AlignStatus::Ok);
    EXPECT_EQ(tensorCount, 2ULL);
    EXPECT_EQ(kvCount, 42ULL);

    writeLe64(wire.bytes + 16U, kMaxGgufMetadataKvCount + 1ULL);
    EXPECT_EQ(validateGgufPrefix(wire, tensorCount, &kvCount), AlignStatus::InvalidHeader);

    // Fragmented allocator: 6 free blocks split into two 3-block holes cannot fit a 4-block tensor.
    ExtentAllocator alloc { };
    ASSERT_EQ(initExtentAllocator(alloc, 29ULL, 0ULL), AllocStatus::Ok); // 9 allocatable blocks: 18..26
    ExtentRange anchor { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, anchor), AllocStatus::Ok); // 18
    ExtentRange mid { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, mid), AllocStatus::Ok); // 19..20 (free)
    ExtentRange wall { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, wall), AllocStatus::Ok); // 21 (kept)
    ExtentRange mid2 { };
    ASSERT_EQ(allocateExtent(alloc, 2ULL, mid2), AllocStatus::Ok); // 22..23 (free)
    ExtentRange tailWall { };
    ASSERT_EQ(allocateExtent(alloc, 1ULL, tailWall), AllocStatus::Ok); // 24 (kept)
    ASSERT_EQ(ironduke::cow::releaseExtent(alloc, mid, 2ULL), AllocStatus::Ok);
    ASSERT_EQ(ironduke::cow::releaseExtent(alloc, mid2, 2ULL), AllocStatus::Ok);
    uint64_t freedBlocks = 0ULL;
    ASSERT_EQ(ironduke::cow::drainQuarantine(alloc, 2ULL, freedBlocks), AllocStatus::Ok);
    // Free space: 2 blocks (19..20), 2 blocks (22..23), 2 blocks (25..26) = 6 blocks total.
    const uint64_t freeBefore = freeBlockCount(alloc);
    ASSERT_EQ(freeBefore, 6ULL);
    const TensorSliceSpec specs[2] = {
        { 1ULL, 0ULL, 8192ULL }, // 2 blocks -> succeeds in hole 19..20
        { 2ULL, 0ULL, 16384ULL }, // 4 blocks -> fails under fragmentation
    };
    AlignedExtentPlan plan { };
    EXPECT_EQ(planGgufTensorLayout(64ULL, specs, 2U, alloc, plan), AlignStatus::OutOfSpace);
    EXPECT_EQ(freeBlockCount(alloc), freeBefore);
}

TEST(Phase008Security, StageR2cWindowGenerationQuotaUnderflowAndAuthorityGate)
{
    TensorWindowMapper mapper { };
    ImmutableExtentPinTable pins { };
    const Digest256 dig = makeDigest(0x44U);
    TensorExportRequest req { };
    req.clientId                      = 3ULL;
    req.subvolumeId                   = 1ULL;
    req.alignedFileOffset             = 4096ULL;
    req.extent                        = { 18ULL, 1ULL };
    req.byteLength                    = 4096U;
    req.requestedProtFlags            = kWindowProtReadOnly;
    req.expectedParent.identity       = { 1ULL, 18ULL, 7ULL };
    req.expectedParent.expectedDigest = dig;
    req.observedDigest                = dig;
    req.observedGeneration            = 6ULL; // stale generation must fail
    SharedWindowDesc win { };
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::MerkleFailed);

    // Unsigned quota underflow protection when tracked total exceeds lowered cap.
    req.observedGeneration     = 7ULL;
    mapper.totalMappedBytes    = 8192ULL;
    mapper.maxTotalMappedBytes = 4096ULL;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::QuotaExceeded);
    mapper.totalMappedBytes    = 0ULL;
    mapper.maxTotalMappedBytes = 67108864ULL;

    // AuthorityGate enforcement: missing pointers, bad badge, denied DAC, and valid grant.
    const Digest256 key = makeDigest(0x77U);
    ironduke::access::AuthorityContext authCtx { };
    authCtx.badgeKey                 = key;
    authCtx.minEpoch                 = 1ULL;
    authCtx.targetSubvolumeId        = 1ULL;
    authCtx.targetInsideBadgeSubtree = true;
    req.authContext                  = &authCtx;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::AccessDenied);

    ironduke::access::CapabilityBadge readBadge { };
    ASSERT_EQ(ironduke::access::mintRootBadge(
                  key, 1ULL, ironduke::posix::InodeId { 10ULL }, 1ULL, ironduke::access::kRightRead, readBadge),
        ironduke::access::BadgeStatus::Ok);
    ironduke::access::CapabilityBadge writeOnlyBadge { };
    ASSERT_EQ(ironduke::access::mintRootBadge(
                  key, 1ULL, ironduke::posix::InodeId { 10ULL }, 1ULL, ironduke::access::kRightWrite, writeOnlyBadge),
        ironduke::access::BadgeStatus::Ok);
    ironduke::access::CallerCreds creds { 1000U, 1000U, 0U, { } };
    ironduke::posix::InodeRecord inode { };
    inode.id       = ironduke::posix::InodeId { 10ULL };
    inode.ownerUid = 1000U;
    inode.ownerGid = 1000U;
    inode.mode     = 0x0100U; // 0400 read-only for owner

    req.callerBadge = &writeOnlyBadge;
    req.callerCreds = &creds;
    req.targetInode = &inode;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::AccessDenied);

    req.callerBadge = &readBadge;
    inode.mode      = 0U; // DAC denies read
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::AccessDenied);

    inode.mode = 0x0100U;
    EXPECT_EQ(exportWindow(mapper, pins, req, win), WindowStatus::Ok);
    EXPECT_EQ(releaseWindow(mapper, pins, win.windowId), WindowStatus::Ok);
}

} // namespace
