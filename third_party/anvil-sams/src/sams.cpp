#include "anvil-sams/sams.hpp"

#include <algorithm>
#include <cstring>
#include <intrin.h>
#include <malloc.h>
#include <memory>
#include <numeric>
#include <vector>

namespace
{
    constexpr uint32_t Alphabet = 256;
    constexpr uint32_t Root = 0;
    constexpr uint32_t NoEdge = 0xFFFFFFFFu;
    constexpr size_t FrontierRows = 4096;

    constexpr uint32_t TagRow = 0;
    constexpr uint32_t TagInline = 1;
    constexpr uint32_t TagBitmap = 2;

    inline uint32_t FirstBit(uint64_t value)
    {
        unsigned long index = 0;
        _BitScanForward64(&index, value);
        return static_cast<uint32_t>(index);
    }

    struct Edge
    {
        uint32_t node;
        uint8_t byte;
    };

    class Trie
    {
    public:
        Trie(const uint8_t* const* patterns, const uint64_t* lengths, const uint32_t* pattern_ids,
             uint32_t pattern_count, bool merge)
        {
            adjacency_.emplace_back();
            fail_.push_back(Root);
            own_.emplace_back();

            for (uint32_t p = 0; p < pattern_count; ++p)
            {
                const uint8_t* pattern = patterns[p];
                const uint64_t length = lengths[p];
                if (pattern == nullptr || length == 0) continue;
                if (length > max_length_) max_length_ = length;
                uint32_t state = Root;
                for (uint64_t k = 0; k < length; ++k) state = Child(state, pattern[k]);
                own_[state].push_back((length << 32) | (pattern_ids ? pattern_ids[p] : p));
            }

            SortEdges();
            BuildFail();
            FlattenOutputs();
            if (merge) MergeOutputs();
        }

        uint32_t NodeCount() const { return node_count_; }
        uint64_t MaxLength() const { return max_length_; }
        const std::vector<uint32_t>& Fail() const { return fail_; }
        const std::vector<uint32_t>& Order() const { return order_; }
        const std::vector<uint32_t>& OutputOffset() const { return output_offset_; }
        const std::vector<uint32_t>& OutputCount() const { return output_count_; }
        const std::vector<uint64_t>& OutputPool() const { return output_pool_; }

        uint32_t Begin(uint32_t node) const { return begin_[node]; }
        uint32_t End(uint32_t node) const { return begin_[node + 1]; }
        uint8_t ByteAt(uint32_t index) const { return bytes_[index]; }
        uint32_t NodeAt(uint32_t index) const { return nodes_[index]; }

        uint32_t FindChild(uint32_t node, uint8_t byte) const
        {
            uint32_t lo = begin_[node];
            uint32_t hi = begin_[node + 1];
            while (lo < hi)
            {
                const uint32_t mid = (lo + hi) >> 1;
                if (bytes_[mid] < byte) lo = mid + 1;
                else hi = mid;
            }
            if (lo < begin_[node + 1] && bytes_[lo] == byte) return nodes_[lo];
            return NoEdge;
        }

    private:
        uint32_t Child(uint32_t node, uint8_t byte)
        {
            for (const auto& edge : adjacency_[node])
                if (edge.byte == byte) return edge.node;
            const uint32_t child = static_cast<uint32_t>(fail_.size());
            adjacency_[node].push_back({child, byte});
            adjacency_.emplace_back();
            fail_.push_back(Root);
            own_.emplace_back();
            return child;
        }

        void SortEdges()
        {
            node_count_ = static_cast<uint32_t>(adjacency_.size());
            begin_.assign(node_count_ + 1, 0);
            for (uint32_t node = 0; node < node_count_; ++node)
                begin_[node + 1] = begin_[node] + static_cast<uint32_t>(adjacency_[node].size());
            bytes_.resize(begin_[node_count_]);
            nodes_.resize(begin_[node_count_]);
            for (uint32_t node = 0; node < node_count_; ++node)
            {
                auto& list = adjacency_[node];
                std::sort(list.begin(), list.end(),
                          [](const Edge& a, const Edge& b) { return a.byte < b.byte; });
                for (size_t i = 0; i < list.size(); ++i)
                {
                    bytes_[begin_[node] + i] = list[i].byte;
                    nodes_[begin_[node] + i] = list[i].node;
                }
                std::vector<Edge>().swap(list);
            }
            std::vector<std::vector<Edge>>().swap(adjacency_);
        }

        void BuildFail()
        {
            order_.reserve(node_count_);
            for (uint32_t index = begin_[Root]; index < begin_[Root + 1]; ++index)
            {
                fail_[nodes_[index]] = Root;
                order_.push_back(nodes_[index]);
            }
            for (size_t head = 0; head < order_.size(); ++head)
            {
                const uint32_t current = order_[head];
                for (uint32_t index = begin_[current]; index < begin_[current + 1]; ++index)
                {
                    const uint8_t byte = bytes_[index];
                    const uint32_t child = nodes_[index];
                    uint32_t back = fail_[current];
                    uint32_t target = FindChild(back, byte);
                    while (target == NoEdge && back != Root)
                    {
                        back = fail_[back];
                        target = FindChild(back, byte);
                    }
                    fail_[child] = target == NoEdge ? Root : target;
                    order_.push_back(child);
                }
            }
        }

        void FlattenOutputs()
        {
            output_offset_.assign(node_count_, 0);
            output_count_.assign(node_count_, 0);
            output_pool_.clear();
            for (uint32_t node = 0; node < node_count_; ++node)
            {
                output_offset_[node] = static_cast<uint32_t>(output_pool_.size());
                output_count_[node] = static_cast<uint32_t>(own_[node].size());
                output_pool_.insert(output_pool_.end(), own_[node].begin(), own_[node].end());
            }
        }

        void MergeOutputs()
        {
            std::vector<uint32_t> offsets(node_count_);
            std::vector<uint32_t> counts(node_count_);
            std::vector<uint64_t> pool;
            for (const uint32_t node : order_)
            {
                const uint32_t back = fail_[node];
                const uint32_t back_count = counts[back];
                const uint32_t own_count = output_count_[node];
                const size_t base = pool.size();
                offsets[node] = static_cast<uint32_t>(base);
                counts[node] = back_count + own_count;
                pool.resize(base + back_count + own_count);
                uint64_t* destination = pool.data();
                if (back_count)
                    std::memcpy(destination + base, destination + offsets[back], sizeof(uint64_t) * back_count);
                if (own_count)
                    std::memcpy(destination + base + back_count, output_pool_.data() + output_offset_[node],
                                sizeof(uint64_t) * own_count);
            }
            output_offset_.swap(offsets);
            output_count_.swap(counts);
            output_pool_.swap(pool);
        }

        std::vector<std::vector<Edge>> adjacency_;
        std::vector<uint32_t> begin_;
        std::vector<uint8_t> bytes_;
        std::vector<uint32_t> nodes_;
        std::vector<uint32_t> fail_;
        std::vector<uint32_t> order_;
        std::vector<uint32_t> output_offset_;
        std::vector<uint32_t> output_count_;
        std::vector<uint64_t> output_pool_;
        std::vector<std::vector<uint64_t>> own_;
        uint32_t node_count_ = 0;
        uint64_t max_length_ = 0;
    };

    inline void Emit(const uint32_t* __restrict offsets, const uint32_t* __restrict counts,
                     const uint64_t* __restrict pool, uint32_t state, uint64_t position,
                     SamsMatch* __restrict matches, uint64_t capacity, uint64_t& total, uint64_t& written)
    {
        const uint32_t count = counts[state];
        if (count == 0) return;
        total += count;
        if (written == capacity) return;
        const uint64_t room = capacity - written;
        const uint64_t take = count < room ? count : room;
        const uint64_t* entries = pool + offsets[state];
        for (uint64_t j = 0; j < take; ++j)
        {
            const uint64_t packed = entries[j];
            matches[written].pattern_id = static_cast<uint32_t>(packed);
            matches[written].length = static_cast<uint32_t>(packed >> 32);
            matches[written].position = position;
            ++written;
        }
    }

    class EngineBase
    {
    public:
        virtual ~EngineBase() = default;
        virtual uint64_t Scan(const uint8_t* text, uint64_t length, SamsMatch* matches, uint64_t capacity) const = 0;
        virtual uint64_t NodeCount() const = 0;
        virtual uint64_t HotRows() const = 0;
        virtual uint64_t MemoryBytes() const = 0;
    };

    class SamsEngine : public EngineBase
    {
    public:
        SamsEngine(const Trie& trie, const uint8_t* sample, uint64_t sample_length, uint32_t budget_rows)
            : window_(trie.MaxLength())
        {
            const uint32_t nodes = trie.NodeCount();
            const std::vector<uint32_t>& order = trie.Order();
            const size_t frontier = order.size() + 1 < FrontierRows ? order.size() + 1 : FrontierRows;

            std::vector<uint32_t> bfs_index(nodes, 0);
            for (size_t i = 0; i < order.size(); ++i) bfs_index[order[i]] = static_cast<uint32_t>(i + 1);

            std::vector<uint64_t> bitmap(static_cast<size_t>(nodes) * 4, 0);
            for (const uint32_t node : order)
            {
                if (bfs_index[node] < frontier) continue;
                const uint32_t back = trie.Fail()[node];
                bitmap[static_cast<size_t>(node) * 4 + 0] = bitmap[static_cast<size_t>(back) * 4 + 0];
                bitmap[static_cast<size_t>(node) * 4 + 1] = bitmap[static_cast<size_t>(back) * 4 + 1];
                bitmap[static_cast<size_t>(node) * 4 + 2] = bitmap[static_cast<size_t>(back) * 4 + 2];
                bitmap[static_cast<size_t>(node) * 4 + 3] = bitmap[static_cast<size_t>(back) * 4 + 3];
                for (uint32_t index = trie.Begin(node); index < trie.End(node); ++index)
                {
                    const uint8_t byte = trie.ByteAt(index);
                    bitmap[static_cast<size_t>(node) * 4 + (byte >> 6)] |= 1ull << (byte & 63);
                }
            }

            size_t compact_slots = 0;
            size_t bitmap_nodes = 0;
            for (uint32_t node = 0; node < nodes; ++node)
            {
                if (bfs_index[node] < frontier) continue;
                const uint32_t rank = Rank(bitmap.data() + static_cast<size_t>(node) * 4);
                if (rank <= 2) continue;
                compact_slots += rank;
                ++bitmap_nodes;
            }

            std::vector<uint32_t> hot;
            if (sample != nullptr && sample_length != 0 && budget_rows != 0 && nodes >= 65536)
                hot = SelectHot(trie, sample, sample_length, budget_rows, frontier, bfs_index);

            const size_t row_base = frontier * Alphabet;
            const size_t hot_base = row_base + compact_slots;
            targets_.assign(hot_base + hot.size() * Alphabet, 0);
            global_.assign(bitmap_nodes * 4, 0);

            std::vector<uint32_t> anchor(nodes, 0);
            for (size_t i = 0; i < frontier; ++i)
            {
                const uint32_t node = i == 0 ? Root : order[i - 1];
                anchor[node] = static_cast<uint32_t>(i * Alphabet);
            }
            for (const uint32_t node : order)
                if (bfs_index[node] >= frontier) anchor[node] = anchor[trie.Fail()[node]];

            node_.assign(nodes, Node{0, 0, 0, TagRow});

            uint32_t bitmap_cursor = 0;
            uint32_t slot_cursor = static_cast<uint32_t>(row_base);
            for (uint32_t node = 0; node < nodes; ++node)
            {
                if (bfs_index[node] < frontier) continue;
                const uint64_t* bits = bitmap.data() + static_cast<size_t>(node) * 4;
                const uint32_t rank = Rank(bits);
                if (rank > 2)
                {
                    Node& record = node_[node];
                    record.a = anchor[node];
                    record.b = bitmap_cursor * 4;
                    record.c = slot_cursor;
                    record.aux = TagBitmap;
                    for (uint32_t word = 0; word < 4; ++word)
                        global_[static_cast<size_t>(bitmap_cursor) * 4 + word] = bits[word];
                    ++bitmap_cursor;
                    slot_cursor += rank;
                }
                else
                {
                    node_[node] = Node{anchor[node], 0, 0, TagRow};
                }
            }
            for (size_t i = 0; i < frontier; ++i)
            {
                const uint32_t node = i == 0 ? Root : order[i - 1];
                node_[node] = Node{anchor[node], 0, 0, TagRow};
            }

            FillRow(trie, Root, anchor[Root]);
            for (const uint32_t node : order)
            {
                if (bfs_index[node] < frontier)
                {
                    FillRow(trie, node, anchor[node]);
                    continue;
                }
                const uint64_t* bits = bitmap.data() + static_cast<size_t>(node) * 4;
                const uint32_t rank = Rank(bits);
                if (rank == 0) continue;
                if (rank <= 2) FillInline(trie, node, bits, anchor[node]);
                else FillBitmap(trie, node, bits);
            }

            for (size_t i = 0; i < hot.size(); ++i)
                FillRow(trie, hot[i], static_cast<uint32_t>(hot_base + i * Alphabet));
            for (size_t i = 0; i < hot.size(); ++i)
                node_[hot[i]] = Node{static_cast<uint32_t>(hot_base + i * Alphabet), 0, 0, TagRow};
            hot_rows_ = hot.size();

            output_offset_ = trie.OutputOffset();
            output_count_ = trie.OutputCount();
            output_pool_ = trie.OutputPool();

            out_bits_.assign((nodes + 63) / 64, 0);
            size_t with_output = 0;
            for (uint32_t node = 0; node < nodes; ++node)
                if (output_count_[node] != 0)
                {
                    out_bits_[node >> 6] |= 1ull << (node & 63);
                    ++with_output;
                }
            filter_output_ = nodes >= 65536 && with_output * 2 <= nodes;

            std::vector<uint64_t>().swap(bitmap);
            std::vector<uint32_t>().swap(anchor);
        }

        uint64_t Scan(const uint8_t* text, uint64_t length, SamsMatch* matches, uint64_t capacity) const override
        {
            return filter_output_
                ? Dispatch<true>(text, length, matches, capacity)
                : Dispatch<false>(text, length, matches, capacity);
        }

        uint64_t NodeCount() const override { return node_.size(); }

        ~SamsEngine() override = default;

        uint64_t HotRows() const override { return hot_rows_; }

        uint64_t MemoryBytes() const override
        {
            return node_.size() * sizeof(Node) + targets_.size() * sizeof(int32_t) + global_.size() * sizeof(uint64_t)
                + out_bits_.size() * sizeof(uint64_t)
                + output_offset_.size() * sizeof(uint32_t) + output_count_.size() * sizeof(uint32_t)
                + output_pool_.size() * sizeof(uint64_t);
        }

    private:
        struct Node
        {
            uint32_t a;
            uint32_t b;
            uint32_t c;
            uint32_t aux;
        };

        static uint32_t Popcount(uint64_t value) { return static_cast<uint32_t>(__popcnt64(value)); }

        static uint32_t Rank(const uint64_t* bits)
        {
            return Popcount(bits[0]) + Popcount(bits[1]) + Popcount(bits[2]) + Popcount(bits[3]);
        }

        __forceinline uint32_t Step(uint32_t state, uint8_t byte) const
        {
            const Node& node = node_[state];
            const uint32_t aux = node.aux;
            const uint32_t tag = aux & 3u;
            if (tag == TagInline)
            {
                const uint32_t next = static_cast<uint32_t>(targets_[node.a + byte]);
                if (((aux >> 2) & 0xFFu) == byte) return node.b;
                if ((aux & (1u << 18)) != 0 && ((aux >> 10) & 0xFFu) == byte) return node.c;
                return next;
            }
            if (tag == TagBitmap) return StepBitmap(node, byte);
            return static_cast<uint32_t>(targets_[node.a + byte]);
        }

        __declspec(noinline) uint32_t StepBitmap(const Node& node, uint8_t byte) const
        {
            const uint64_t* bits = global_.data() + node.b;
            const uint32_t word = byte >> 6;
            const uint64_t bit = 1ull << (byte & 63);
            if ((bits[word] & bit) == 0) return static_cast<uint32_t>(targets_[node.a + byte]);
            uint32_t prefix = 0;
            switch (word)
            {
            case 3: prefix += Popcount(bits[2]); [[fallthrough]];
            case 2: prefix += Popcount(bits[1]); [[fallthrough]];
            case 1: prefix += Popcount(bits[0]); [[fallthrough]];
            default: break;
            }
            prefix += Popcount(bits[word] & (bit - 1));
            return static_cast<uint32_t>(targets_[node.c + prefix]);
        }

        static std::vector<uint32_t> SelectHot(const Trie& trie, const uint8_t* sample, uint64_t sample_length,
                                               uint32_t budget_rows, size_t frontier,
                                               const std::vector<uint32_t>& bfs_index)
        {
            const uint32_t nodes = trie.NodeCount();
            std::vector<uint32_t> visits(nodes, 0);
            uint32_t state = Root;
            for (uint64_t i = 0; i < sample_length; ++i)
            {
                const uint8_t byte = sample[i];
                uint32_t next = trie.FindChild(state, byte);
                uint32_t back = state;
                while (next == NoEdge && back != Root)
                {
                    back = trie.Fail()[back];
                    next = trie.FindChild(back, byte);
                }
                state = next == NoEdge ? Root : next;
                ++visits[state];
            }

            std::vector<uint32_t> index(nodes);
            std::iota(index.begin(), index.end(), 0u);
            const size_t limit = std::min<size_t>(static_cast<size_t>(budget_rows), static_cast<size_t>(nodes) / 8);
            if (limit == 0) return {};
            std::partial_sort(index.begin(), index.begin() + limit, index.end(), [&](uint32_t a, uint32_t b) {
                if (visits[a] != visits[b]) return visits[a] > visits[b];
                return bfs_index[a] < bfs_index[b];
            });

            std::vector<uint32_t> chosen;
            chosen.reserve(limit);
            uint64_t covered = 0;
            const uint64_t target = sample_length / 5 * 3;
            for (size_t i = 0; i < limit; ++i)
            {
                if (bfs_index[index[i]] < frontier) continue;
                chosen.push_back(index[i]);
                covered += visits[index[i]];
                if (covered >= target) break;
            }
            if (covered * 2 < sample_length) return {};
            return chosen;
        }

        uint32_t EdgeTarget(const Trie& trie, uint32_t node, uint8_t byte, uint32_t back) const
        {
            const uint32_t child = trie.FindChild(node, byte);
            return child != NoEdge ? child : Step(back, byte);
        }

        void FillRow(const Trie& trie, uint32_t node, uint32_t base)
        {
            if (node == Root)
            {
                for (uint32_t byte = 0; byte < Alphabet; ++byte) targets_[base + byte] = Root;
            }
            else
            {
                const uint32_t back = trie.Fail()[node];
                for (uint32_t byte = 0; byte < Alphabet; ++byte)
                    targets_[base + byte] = static_cast<int32_t>(Step(back, static_cast<uint8_t>(byte)));
            }
            for (uint32_t index = trie.Begin(node); index < trie.End(node); ++index)
                targets_[base + trie.ByteAt(index)] = static_cast<int32_t>(trie.NodeAt(index));
        }

        void FillInline(const Trie& trie, uint32_t node, const uint64_t* bits, uint32_t base)
        {
            const uint32_t back = trie.Fail()[node];
            uint32_t values[2] = {0, 0};
            uint32_t labels[2] = {0, 0};
            uint32_t count = 0;
            for (uint32_t word = 0; word < 4; ++word)
            {
                uint64_t live = bits[word];
                while (live != 0)
                {
                    const uint8_t byte = static_cast<uint8_t>((word << 6) + FirstBit(live));
                    live &= live - 1;
                    labels[count] = byte;
                    values[count] = EdgeTarget(trie, node, byte, back);
                    ++count;
                }
            }
            Node& record = node_[node];
            record.a = base;
            record.b = values[0];
            record.c = values[1];
            record.aux = count > 1
                ? (TagInline | (labels[0] << 2) | (labels[1] << 10) | (1u << 18))
                : (TagInline | (labels[0] << 2));
        }

        void FillBitmap(const Trie& trie, uint32_t node, const uint64_t* bits)
        {
            const uint32_t back = trie.Fail()[node];
            uint32_t cursor = node_[node].c;
            for (uint32_t word = 0; word < 4; ++word)
            {
                uint64_t live = bits[word];
                while (live != 0)
                {
                    const uint8_t byte = static_cast<uint8_t>((word << 6) + FirstBit(live));
                    live &= live - 1;
                    targets_[cursor++] = static_cast<int32_t>(EdgeTarget(trie, node, byte, back));
                }
            }
        }

        template <bool Filter>
        uint64_t Dispatch(const uint8_t* text, uint64_t length, SamsMatch* matches, uint64_t capacity) const
        {
            const uint64_t lanes = length / ((window_ << 3) + 64);
            if (lanes >= 16) return Rounds<16, Filter>(text, length, matches, capacity);
            if (lanes >= 8) return Rounds<8, Filter>(text, length, matches, capacity);
            if (lanes >= 4) return Rounds<4, Filter>(text, length, matches, capacity);
            if (lanes >= 2) return Rounds<2, Filter>(text, length, matches, capacity);
            return Rounds<1, Filter>(text, length, matches, capacity);
        }

        template <uint32_t C, bool Filter>
        uint64_t Rounds(const uint8_t* text, uint64_t length, SamsMatch* matches, uint64_t capacity) const
        {
            const uint32_t* __restrict offsets = output_offset_.data();
            const uint32_t* __restrict counts = output_count_.data();
            const uint64_t* __restrict pool = output_pool_.data();
            const uint64_t* __restrict out = out_bits_.data();
            const uint64_t window = window_;

            uint64_t start[C];
            uint64_t steps[C];
            uint32_t state[C];

            uint64_t min_steps = length;
            for (uint32_t c = 0; c < C; ++c)
            {
                const uint64_t begin = length * c / C;
                const uint64_t step = length * (c + 1) / C - begin;
                start[c] = begin;
                steps[c] = step;
                if (step < min_steps) min_steps = step;
            }

            for (uint32_t c = 0; c < C; ++c)
            {
                const uint64_t from = start[c] > window ? start[c] - window : 0;
                uint32_t s = Root;
                for (uint64_t i = from; i < start[c]; ++i) s = Step(s, text[i]);
                state[c] = s;
            }

            uint64_t total = 0;
            uint64_t written = 0;

            for (uint64_t i = 0; i < min_steps; ++i)
            {
                for (uint32_t c = 0; c < C; ++c)
                {
                    const uint32_t s = Step(state[c], text[start[c] + i]);
                    state[c] = s;
                    if constexpr (Filter)
                    {
                        if (((out[s >> 6] >> (s & 63)) & 1ull) == 0) continue;
                    }
                    Emit(offsets, counts, pool, s, start[c] + i, matches, capacity, total, written);
                }
            }

            for (uint32_t c = 0; c < C; ++c)
            {
                if (min_steps == steps[c]) continue;
                const uint64_t i = start[c] + min_steps;
                const uint32_t s = Step(state[c], text[i]);
                if constexpr (Filter)
                {
                    if (((out[s >> 6] >> (s & 63)) & 1ull) == 0) continue;
                }
                Emit(offsets, counts, pool, s, i, matches, capacity, total, written);
            }
            return total;
        }

        std::vector<Node> node_;
        std::vector<int32_t> targets_;
        std::vector<uint64_t> global_;
        std::vector<uint64_t> out_bits_;
        bool filter_output_ = false;
        size_t hot_rows_ = 0;
        std::vector<uint32_t> output_offset_;
        std::vector<uint32_t> output_count_;
        std::vector<uint64_t> output_pool_;
        uint64_t window_ = 0;
    };

    class MaskedEngine : public EngineBase
    {
    public:
        MaskedEngine(const uint64_t* masks, const uint64_t* lengths, const uint32_t* ids, uint32_t count,
                     const uint8_t* sample, uint64_t sample_length, uint32_t budget_rows)
        {
            uint64_t tokens = 0;
            for (uint32_t p = 0; p < count; ++p) tokens += lengths[p];
            masks_.assign(masks, masks + tokens * 4);
            pattern_.resize(count);

            std::vector<std::vector<uint8_t>> atom_data;
            uint64_t token_base = 0;
            for (uint32_t p = 0; p < count; ++p)
            {
                MaskedPattern& pattern = pattern_[p];
                pattern.TokenBase = token_base;
                pattern.Length = static_cast<uint32_t>(lengths[p]);
                pattern.Id = ids != nullptr ? ids[p] : p;

                uint32_t best_start = 0;
                uint32_t best_length = 0;
                uint32_t run_start = 0;
                uint32_t run_length = 0;
                for (uint32_t k = 0; k <= pattern.Length; ++k)
                {
                    const int32_t byte = k < pattern.Length ? SingleByte(token_base + k) : -1;
                    if (byte >= 0)
                    {
                        if (run_length == 0) run_start = k;
                        ++run_length;
                        continue;
                    }
                    if (run_length > best_length)
                    {
                        best_length = run_length;
                        best_start = run_start;
                    }
                    run_length = 0;
                }
                pattern.AtomStart = best_start;
                pattern.AtomLength = best_length;
                token_base += pattern.Length;

                if (pattern.Length == 0) continue;
                if (best_length == 0)
                {
                    noatom_.push_back(p);
                    continue;
                }

                std::vector<uint8_t> atom(best_length);
                for (uint32_t k = 0; k < best_length; ++k)
                    atom[k] = static_cast<uint8_t>(SingleByte(pattern.TokenBase + best_start + k));
                atom_pattern_.push_back(p);
                atom_data.push_back(std::move(atom));
            }

            if (!atom_data.empty())
            {
                std::vector<const uint8_t*> pointers;
                std::vector<uint64_t> atom_lengths;
                std::vector<uint32_t> atom_ids;
                pointers.reserve(atom_data.size());
                atom_lengths.reserve(atom_data.size());
                atom_ids.reserve(atom_data.size());
                for (size_t i = 0; i < atom_data.size(); ++i)
                {
                    pointers.push_back(atom_data[i].data());
                    atom_lengths.push_back(atom_data[i].size());
                    atom_ids.push_back(static_cast<uint32_t>(i));
                }
                const Trie trie(pointers.data(), atom_lengths.data(), atom_ids.data(),
                                static_cast<uint32_t>(atom_data.size()), true);
                inner_.reset(new SamsEngine(trie, sample, sample_length, budget_rows));
            }
        }

        uint64_t Scan(const uint8_t* text, uint64_t length, SamsMatch* matches, uint64_t capacity) const override
        {
            hits_.clear();
            if (inner_ != nullptr)
            {
                const int64_t count = static_cast<int64_t>(inner_->Scan(text, length, nullptr, 0));
                if (count > 0)
                {
                    atom_hits_.resize(static_cast<size_t>(count));
                    inner_->Scan(text, length, atom_hits_.data(), atom_hits_.size());
                    for (size_t i = 0; i < static_cast<size_t>(count); ++i)
                    {
                        const SamsMatch& hit = atom_hits_[i];
                        const MaskedPattern& pattern = pattern_[atom_pattern_[hit.pattern_id]];
                        const int64_t start = static_cast<int64_t>(hit.position)
                            - static_cast<int64_t>(pattern.AtomStart) - static_cast<int64_t>(pattern.AtomLength) + 1;
                        const int64_t end = Verify(pattern, text, length, start);
                        if (end >= 0)
                            hits_.push_back(SamsMatch{pattern.Id, pattern.Length, static_cast<uint64_t>(end)});
                    }
                }
            }
            for (const uint32_t p : noatom_)
            {
                const MaskedPattern& pattern = pattern_[p];
                for (uint64_t start = 0; start + pattern.Length <= length; ++start)
                {
                    const int64_t end = Verify(pattern, text, length, static_cast<int64_t>(start));
                    if (end >= 0)
                        hits_.push_back(SamsMatch{pattern.Id, pattern.Length, static_cast<uint64_t>(end)});
                }
            }
            const uint64_t written = hits_.size() < capacity ? hits_.size() : capacity;
            for (uint64_t i = 0; i < written; ++i) matches[i] = hits_[static_cast<size_t>(i)];
            return hits_.size();
        }

        uint64_t NodeCount() const override { return inner_ != nullptr ? inner_->NodeCount() : 1; }

        uint64_t HotRows() const override { return inner_ != nullptr ? inner_->HotRows() : 0; }

        uint64_t MemoryBytes() const override
        {
            return masks_.size() * sizeof(uint64_t) + pattern_.size() * sizeof(MaskedPattern)
                + atom_pattern_.size() * sizeof(uint32_t) + noatom_.size() * sizeof(uint32_t)
                + (inner_ != nullptr ? inner_->MemoryBytes() : 0);
        }

    private:
        struct MaskedPattern
        {
            uint64_t TokenBase;
            uint32_t Length;
            uint32_t Id;
            uint32_t AtomStart;
            uint32_t AtomLength;
        };

        int32_t SingleByte(uint64_t token) const
        {
            uint32_t seen = 0;
            int32_t byte = -1;
            for (uint32_t word = 0; word < 4; ++word)
            {
                uint64_t live = masks_[token * 4 + word];
                while (live != 0)
                {
                    if (++seen > 1) return -1;
                    byte = static_cast<int32_t>((word << 6) + FirstBit(live));
                    live &= live - 1;
                }
            }
            return seen == 1 ? byte : -1;
        }

        int64_t Verify(const MaskedPattern& pattern, const uint8_t* text, uint64_t length, int64_t start) const
        {
            if (start < 0) return -1;
            if (static_cast<uint64_t>(start) + pattern.Length > length) return -1;
            for (uint32_t k = 0; k < pattern.Length; ++k)
            {
                const uint32_t byte = text[start + k];
                const uint64_t* token = masks_.data() + (pattern.TokenBase + k) * 4;
                if (((token[byte >> 6] >> (byte & 63)) & 1ull) == 0) return -1;
            }
            return start + static_cast<int64_t>(pattern.Length) - 1;
        }

        std::vector<uint64_t> masks_;
        std::vector<MaskedPattern> pattern_;
        std::vector<uint32_t> atom_pattern_;
        std::vector<uint32_t> noatom_;
        std::unique_ptr<SamsEngine> inner_;
        mutable std::vector<SamsMatch> hits_;
        mutable std::vector<SamsMatch> atom_hits_;
    };
}

extern "C" SAMS_API void* AnvilSamsCreateEx(const uint8_t* const* patterns, const uint64_t* lengths,
                                            const uint32_t* pattern_ids, uint32_t pattern_count,
                                            int32_t merge_outputs, const uint8_t* sample, uint64_t sample_length,
                                            uint32_t hot_rows)
{
    if (patterns == nullptr || lengths == nullptr || pattern_count == 0) return nullptr;
    const Trie trie(patterns, lengths, pattern_ids, pattern_count, merge_outputs != 0);
    return new SamsEngine(trie, sample, sample_length, hot_rows);
}

extern "C" SAMS_API void* AnvilSamsCreate(const uint8_t* const* patterns, const uint64_t* lengths,
                                          const uint32_t* pattern_ids, uint32_t pattern_count,
                                          int32_t merge_outputs)
{
    return AnvilSamsCreateEx(patterns, lengths, pattern_ids, pattern_count, merge_outputs, nullptr, 0, 0);
}

extern "C" SAMS_API void* AnvilSamsCreateMasked(const uint64_t* masks, const uint64_t* lengths,
                                                const uint32_t* pattern_ids, uint32_t pattern_count,
                                                int32_t merge_outputs, const uint8_t* sample, uint64_t sample_length,
                                                uint32_t hot_rows)
{
    if (masks == nullptr || lengths == nullptr || pattern_count == 0) return nullptr;
    (void) merge_outputs;
    return new MaskedEngine(masks, lengths, pattern_ids, pattern_count, sample, sample_length, hot_rows);
}

extern "C" SAMS_API void AnvilSamsDestroy(void* handle)
{
    delete static_cast<EngineBase*>(handle);
}

extern "C" SAMS_API int64_t AnvilSamsSearch(void* handle, const uint8_t* text, uint64_t length,
                                            SamsMatch* matches, uint64_t capacity)
{
    const EngineBase* engine = static_cast<const EngineBase*>(handle);
    if (engine == nullptr) return -1;
    if (text == nullptr && length != 0) return -1;
    if (matches == nullptr) capacity = 0;
    return static_cast<int64_t>(engine->Scan(text, length, matches, capacity));
}

extern "C" SAMS_API uint64_t AnvilSamsNodeCount(void* handle)
{
    const EngineBase* engine = static_cast<const EngineBase*>(handle);
    return engine == nullptr ? 0 : engine->NodeCount();
}

extern "C" SAMS_API uint64_t AnvilSamsHotRows(void* handle)
{
    const EngineBase* engine = static_cast<const EngineBase*>(handle);
    return engine == nullptr ? 0 : engine->HotRows();
}

extern "C" SAMS_API uint64_t AnvilSamsMemoryBytes(void* handle)
{
    const EngineBase* engine = static_cast<const EngineBase*>(handle);
    return engine == nullptr ? 0 : engine->MemoryBytes();
}
