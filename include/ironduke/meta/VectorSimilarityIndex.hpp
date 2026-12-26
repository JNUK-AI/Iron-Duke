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
    if (index.bucketCount == 0U) {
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
    if (index.bucketCount == 0U) {
        return VectorIndexStatus::NoCentroids;
    }
    for (size_t i = 0U; i < kMaxTopKResults; ++i) {
        outHits[i] = VectorHit { };
    }
    for (size_t b = 0U; b < index.bucketCount; ++b) {
        const CentroidBucket& bucket = index.buckets[b];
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
