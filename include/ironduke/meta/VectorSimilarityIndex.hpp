#pragma once

#include "ironduke/meta/VectorQuantiser.hpp"

#include <stddef.h>
#include <stdint.h>

/// @brief Provenance ledgers, schema-typed attributes, namespace guards, and Q15 vector indexes.
namespace ironduke::meta {

/// @brief Maximum centroid partition buckets in one bounded similarity index.
inline constexpr size_t kMaxCentroidBuckets = 8U;

/// @brief Maximum indexed vectors stored inside one centroid bucket.
inline constexpr size_t kMaxVectorsPerBucket = 16U;

/// @brief Maximum top-`K` results returned by a single similarity query.
inline constexpr size_t kMaxTopKResults = 16U;

/// @brief Fixed wire block byte size for packed centroid bucket persistence (`4096 B`).
inline constexpr size_t kVectorBlockBytes = 4096U;

/// @brief Status codes emitted by centroid vector indexing and top-`K` query calls.
/// @satisfies REQ-ID-008-06
enum class VectorIndexStatus : uint8_t {
    /// @brief Operation completed cleanly.
    Ok = 0U,
    /// @brief Vector, centroid, or query parameters failed validation.
    InvalidArgs = 1U,
    /// @brief Bucket table or target centroid bucket reached capacity.
    IndexFull = 2U,
    /// @brief No centroids were registered before inserting or querying.
    NoCentroids = 3U,
};

/// @brief Deterministic similarity hit pairing inode identifier and integer score.
/// @satisfies REQ-ID-008-06
struct VectorHit {
    /// @brief Matching file inode identifier.
    uint64_t inodeId { 0ULL };
    /// @brief Exact `64`-bit integer dot-product similarity score.
    int64_t score { 0LL };
};

/// @brief Centroid-partitioned bucket grouping nearby `Q15` vectors.
/// @satisfies REQ-ID-008-06
struct CentroidBucket {
    /// @brief True while this bucket owns an active centroid vector.
    bool active { false };
    /// @brief Centroid representative vector for partition assignment.
    Q15Vector centroid { };
    /// @brief Number of vectors stored inside this bucket.
    size_t count { 0U };
    /// @brief Inode identifiers parallel to `vectors`.
    uint64_t inodeIds[kMaxVectorsPerBucket] { };
    /// @brief Quantised `Q15` vectors stored in this partition.
    Q15Vector vectors[kMaxVectorsPerBucket] { };
};

/// @brief Bounded centroid-partitioned `Q15` vector similarity index.
/// @satisfies REQ-ID-008-06
struct VectorSimilarityIndex {
    /// @brief Shared vector dimensionality enforced across all buckets.
    uint16_t dims { 0U };
    /// @brief Number of active centroid buckets (`0..8`).
    size_t bucketCount { 0U };
    /// @brief Fixed array of centroid partition buckets.
    CentroidBucket buckets[kMaxCentroidBuckets] { };
};

/// @brief Register a centroid bucket establishing partition routing for vector inserts.
/// @satisfies REQ-ID-008-06
/// @param index Target similarity index updated in place.
/// @param centroid Normalised centroid `Q15` vector.
/// @param outBucket Output assigned bucket index (`0..7`).
/// @return `VectorIndexStatus::Ok`, `InvalidArgs`, or `IndexFull`.
[[nodiscard]] constexpr VectorIndexStatus registerCentroid(
    VectorSimilarityIndex& index, const Q15Vector& centroid, size_t& outBucket) noexcept
{
    if ((centroid.dims < kMinVectorDims) || (centroid.dims > kMaxVectorDims)) {
        return VectorIndexStatus::InvalidArgs;
    }
    if ((index.dims != 0U) && (index.dims != centroid.dims)) {
        return VectorIndexStatus::InvalidArgs;
    }
    if (index.bucketCount >= kMaxCentroidBuckets) {
        return VectorIndexStatus::IndexFull;
    }
    const size_t slot            = index.bucketCount;
    index.dims                   = centroid.dims;
    index.buckets[slot].active   = true;
    index.buckets[slot].centroid = centroid;
    index.buckets[slot].count    = 0U;
    ++index.bucketCount;
    outBucket = slot;
    return VectorIndexStatus::Ok;
}

/// @brief Insert a `Q15` vector into the closest centroid bucket by integer dot product.
/// @satisfies REQ-ID-008-06
/// @param index Target similarity index.
/// @param inodeId Non-zero inode identifier linked to the embedding.
/// @param vec Normalised `Q15` vector to insert.
/// @return `VectorIndexStatus::Ok`, `InvalidArgs`, `NoCentroids`, or `IndexFull`.
[[nodiscard]] constexpr VectorIndexStatus insertVector(
    VectorSimilarityIndex& index, uint64_t inodeId, const Q15Vector& vec) noexcept
{
    if ((inodeId == 0ULL) || (vec.dims != index.dims)) {
        return VectorIndexStatus::InvalidArgs;
    }
    if ((index.bucketCount == 0U) || (index.bucketCount > kMaxCentroidBuckets)) {
        return VectorIndexStatus::NoCentroids;
    }
    size_t bestBucket = 0U;
    int64_t bestScore = dotProductQ15(index.buckets[0].centroid, vec);
    for (size_t b = 1U; b < index.bucketCount; ++b) {
        const int64_t score = dotProductQ15(index.buckets[b].centroid, vec);
        if (score > bestScore) {
            bestScore  = score;
            bestBucket = b;
        }
    }
    CentroidBucket& bucket = index.buckets[bestBucket];
    if (bucket.count >= kMaxVectorsPerBucket) {
        return VectorIndexStatus::IndexFull;
    }
    bucket.inodeIds[bucket.count] = inodeId;
    bucket.vectors[bucket.count]  = vec;
    ++bucket.count;
    return VectorIndexStatus::Ok;
}

/// @brief Rank deterministic top-`K` matches using exact `64`-bit integer dot products.
/// @satisfies REQ-ID-008-06
/// @param index Similarity index to search.
/// @param query Normalised `Q15` query vector.
/// @param maxHits Maximum number of ranked results requested (`1..16`).
/// @param outHits Output array receiving sorted hits (`score desc, inodeId asc`).
/// @param outCount Output count of populated entries in `outHits`.
/// @return `VectorIndexStatus::Ok`, `InvalidArgs`, or `NoCentroids`.
// clean-allow: CC-004
[[nodiscard]] constexpr VectorIndexStatus queryTopK(const VectorSimilarityIndex& index, const Q15Vector& query,
    size_t maxHits, VectorHit (&outHits)[kMaxTopKResults], size_t& outCount) noexcept
{
    outCount = 0U;
    if ((query.dims != index.dims) || (maxHits == 0U) || (maxHits > kMaxTopKResults)) {
        return VectorIndexStatus::InvalidArgs;
    }
    if ((index.bucketCount == 0U) || (index.bucketCount > kMaxCentroidBuckets)) {
        return VectorIndexStatus::NoCentroids;
    }
    for (size_t i = 0U; i < kMaxTopKResults; ++i) {
        outHits[i] = VectorHit { };
    }
    for (size_t b = 0U; b < index.bucketCount; ++b) {
        const CentroidBucket& bucket = index.buckets[b];
        if (bucket.count > kMaxVectorsPerBucket) {
            return VectorIndexStatus::InvalidArgs;
        }
        for (size_t v = 0U; v < bucket.count; ++v) {
            const VectorHit cand { bucket.inodeIds[v], dotProductQ15(bucket.vectors[v], query) };
            size_t pos = outCount;
            while (pos > 0U) {
                const VectorHit& prev = outHits[pos - 1U];
                const bool better
                    = (cand.score > prev.score) || ((cand.score == prev.score) && (cand.inodeId < prev.inodeId));
                if (!better) {
                    break;
                }
                if (pos < maxHits) {
                    outHits[pos] = prev;
                }
                --pos;
            }
            if (pos < maxHits) {
                outHits[pos] = cand;
                if (outCount < maxHits) {
                    ++outCount;
                }
            }
        }
    }
    return VectorIndexStatus::Ok;
}

/// @brief Pack one centroid bucket into a fixed `4096 B` little-endian wire block.
/// @satisfies REQ-ID-008-06
/// @param bucket Source centroid bucket containing `Q15` embeddings.
/// @param dims Shared vector dimensionality (`kMinVectorDims..kMaxVectorDims`).
/// @param outBlock Destination `4096 B` wire block buffer.
/// @return `VectorIndexStatus::Ok`, `InvalidArgs`, or `IndexFull`.
[[nodiscard]] constexpr VectorIndexStatus encodeCentroidBucketBlock(
    const CentroidBucket& bucket, uint16_t dims, uint8_t (&outBlock)[kVectorBlockBytes]) noexcept
{
    if ((dims < kMinVectorDims) || (dims > kMaxVectorDims) || (bucket.count > kMaxVectorsPerBucket)) {
        return VectorIndexStatus::InvalidArgs;
    }
    const size_t entryBytes = 8U + (static_cast<size_t>(dims) * 2U);
    if ((16U + (bucket.count * entryBytes)) > kVectorBlockBytes) {
        return VectorIndexStatus::IndexFull;
    }
    for (size_t i = 0U; i < kVectorBlockBytes; ++i) {
        outBlock[i] = 0U;
    }
    outBlock[0] = static_cast<uint8_t>(static_cast<uint32_t>(dims) & 0xFFU);
    outBlock[1] = static_cast<uint8_t>((static_cast<uint32_t>(dims) >> 8U) & 0xFFU);
    outBlock[2] = static_cast<uint8_t>(bucket.count & 0xFFU);
    outBlock[3] = static_cast<uint8_t>(bucket.active ? 1U : 0U);
    size_t pos  = 16U;
    for (size_t v = 0U; v < bucket.count; ++v) {
        const uint64_t id = bucket.inodeIds[v];
        for (size_t b = 0U; b < 8U; ++b) {
            outBlock[pos + b] = static_cast<uint8_t>((id >> (b * 8U)) & 0xFFULL);
        }
        pos += 8U;
        for (size_t d = 0U; d < static_cast<size_t>(dims); ++d) {
            const uint16_t bits = static_cast<uint16_t>(bucket.vectors[v].values[d]);
            outBlock[pos]       = static_cast<uint8_t>(static_cast<uint32_t>(bits) & 0xFFU);
            outBlock[pos + 1U]  = static_cast<uint8_t>((static_cast<uint32_t>(bits) >> 8U) & 0xFFU);
            pos += 2U;
        }
    }
    return VectorIndexStatus::Ok;
}

/// @brief Decode one fixed `4096 B` wire block into a centroid bucket descriptor.
/// @satisfies REQ-ID-008-06
/// @param block Source `4096 B` wire block buffer.
/// @param outDims Output decoded vector dimensionality.
/// @param outBucket Destination centroid bucket populated on success.
/// @return `VectorIndexStatus::Ok` or `InvalidArgs`.
[[nodiscard]] constexpr VectorIndexStatus decodeCentroidBucketBlock(
    const uint8_t (&block)[kVectorBlockBytes], uint16_t& outDims, CentroidBucket& outBucket) noexcept
{
    const uint16_t dims
        = static_cast<uint16_t>(static_cast<uint32_t>(block[0]) | (static_cast<uint32_t>(block[1]) << 8U));
    const size_t count = static_cast<size_t>(block[2]);
    if ((dims < kMinVectorDims) || (dims > kMaxVectorDims) || (count > kMaxVectorsPerBucket) || (block[3] > 1U)) {
        return VectorIndexStatus::InvalidArgs;
    }
    const size_t entryBytes = 8U + (static_cast<size_t>(dims) * 2U);
    if ((16U + (count * entryBytes)) > kVectorBlockBytes) {
        return VectorIndexStatus::InvalidArgs;
    }
    outDims          = dims;
    outBucket        = CentroidBucket { };
    outBucket.active = (block[3] == 1U);
    outBucket.count  = count;
    size_t pos       = 16U;
    for (size_t v = 0U; v < count; ++v) {
        uint64_t id = 0ULL;
        for (size_t b = 0U; b < 8U; ++b) {
            id = id | (static_cast<uint64_t>(block[pos + b]) << (b * 8U));
        }
        outBucket.inodeIds[v]     = id;
        outBucket.vectors[v].dims = dims;
        pos += 8U;
        for (size_t d = 0U; d < static_cast<size_t>(dims); ++d) {
            const uint16_t bits = static_cast<uint16_t>(
                static_cast<uint32_t>(block[pos]) | (static_cast<uint32_t>(block[pos + 1U]) << 8U));
            outBucket.vectors[v].values[d] = static_cast<int16_t>(bits);
            pos += 2U;
        }
    }
    return VectorIndexStatus::Ok;
}

/// @brief Rank deterministic top-`K` matches by probing only the closest `probeBuckets` centroids.
/// @satisfies REQ-ID-008-06
/// @param index Similarity index to search.
/// @param query Normalised `Q15` query vector.
/// @param maxHits Maximum ranked results requested (`1..16`).
/// @param probeBuckets Maximum closest centroid buckets scanned (`1..8`).
/// @param outHits Output array receiving sorted hits (`score desc, inodeId asc`).
/// @param outCount Output count of populated entries in `outHits`.
/// @return `VectorIndexStatus::Ok`, `InvalidArgs`, or `NoCentroids`.
// clean-allow: CC-001, CC-002, CC-004
[[nodiscard]] constexpr VectorIndexStatus queryTopKPruned(const VectorSimilarityIndex& index, const Q15Vector& query,
    size_t maxHits, size_t probeBuckets, VectorHit (&outHits)[kMaxTopKResults], size_t& outCount) noexcept
{
    outCount = 0U;
    if ((query.dims != index.dims) || (maxHits == 0U) || (maxHits > kMaxTopKResults) || (probeBuckets == 0U)) {
        return VectorIndexStatus::InvalidArgs;
    }
    if ((index.bucketCount == 0U) || (index.bucketCount > kMaxCentroidBuckets)) {
        return VectorIndexStatus::NoCentroids;
    }
    size_t order[kMaxCentroidBuckets] { };
    int64_t scores[kMaxCentroidBuckets] { };
    for (size_t b = 0U; b < index.bucketCount; ++b) {
        order[b]  = b;
        scores[b] = dotProductQ15(index.buckets[b].centroid, query);
    }
    for (size_t i = 0U; i < index.bucketCount; ++i) {
        for (size_t j = i + 1U; j < index.bucketCount; ++j) {
            if ((scores[j] > scores[i]) || ((scores[j] == scores[i]) && (order[j] < order[i]))) {
                const int64_t ts = scores[i];
                scores[i]        = scores[j];
                scores[j]        = ts;
                const size_t ti  = order[i];
                order[i]         = order[j];
                order[j]         = ti;
            }
        }
    }
    for (size_t i = 0U; i < kMaxTopKResults; ++i) {
        outHits[i] = VectorHit { };
    }
    const size_t scanCount = (probeBuckets < index.bucketCount) ? probeBuckets : index.bucketCount;
    for (size_t s = 0U; s < scanCount; ++s) {
        const CentroidBucket& bucket = index.buckets[order[s]];
        if (bucket.count > kMaxVectorsPerBucket) {
            return VectorIndexStatus::InvalidArgs;
        }
        for (size_t v = 0U; v < bucket.count; ++v) {
            const VectorHit cand { bucket.inodeIds[v], dotProductQ15(bucket.vectors[v], query) };
            size_t pos = outCount;
            while (pos > 0U) {
                const VectorHit& prev = outHits[pos - 1U];
                const bool better
                    = (cand.score > prev.score) || ((cand.score == prev.score) && (cand.inodeId < prev.inodeId));
                if (!better) {
                    break;
                }
                if (pos < maxHits) {
                    outHits[pos] = prev;
                }
                --pos;
            }
            if (pos < maxHits) {
                outHits[pos] = cand;
                if (outCount < maxHits) {
                    ++outCount;
                }
            }
        }
    }
    return VectorIndexStatus::Ok;
}

} // namespace ironduke::meta
