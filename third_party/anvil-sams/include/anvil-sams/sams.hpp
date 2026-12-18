#pragma once

#include <cstdint>

#if defined(SAMS_EXPORTS)
#define SAMS_API __declspec(dllexport)
#else
#define SAMS_API __declspec(dllimport)
#endif

struct SamsMatch
{
    uint32_t pattern_id;
    uint32_t length;
    uint64_t position;
};

extern "C" SAMS_API void* AnvilSamsCreate(const uint8_t* const* patterns, const uint64_t* lengths,
                                          const uint32_t* pattern_ids, uint32_t pattern_count,
                                          int32_t merge_outputs);

extern "C" SAMS_API void* AnvilSamsCreateEx(const uint8_t* const* patterns, const uint64_t* lengths,
                                            const uint32_t* pattern_ids, uint32_t pattern_count,
                                            int32_t merge_outputs, const uint8_t* sample, uint64_t sample_length,
                                            uint32_t hot_rows);

extern "C" SAMS_API void* AnvilSamsCreateMasked(const uint64_t* masks, const uint64_t* lengths,
                                                const uint32_t* pattern_ids, uint32_t pattern_count,
                                                int32_t merge_outputs, const uint8_t* sample, uint64_t sample_length,
                                                uint32_t hot_rows);

extern "C" SAMS_API void AnvilSamsDestroy(void* handle);

extern "C" SAMS_API int64_t AnvilSamsSearch(void* handle, const uint8_t* text, uint64_t length, SamsMatch* matches,
                                            uint64_t capacity);

extern "C" SAMS_API uint64_t AnvilSamsNodeCount(void* handle);

extern "C" SAMS_API uint64_t AnvilSamsHotRows(void* handle);

extern "C" SAMS_API uint64_t AnvilSamsMemoryBytes(void* handle);
