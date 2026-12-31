/* pmx_stream_impl.h: what a carrier implements. Private to the core. */
#ifndef PMX_STREAM_IMPL_H
#define PMX_STREAM_IMPL_H

#include "proximight/pmx_stream.h"

typedef struct pmx_stream_ops {
    pmx_io (*recv)(void *impl, void *buf, size_t cap, size_t *got);
    pmx_io (*send)(void *impl, const void *buf, size_t len, size_t *sent);
    pmx_io (*flush)(void *impl);
    pmx_io (*finish_send)(void *impl);
    unsigned (*wants)(const void *impl, bool recv, bool send);
    pmx_socket (*socket)(const void *impl);
    void (*close)(void *impl, bool reset); /* frees impl */
    bool (*pending)(const void *impl);     /* NULL: never */
} pmx_stream_ops;

/* NULL when out of memory; the caller still owns impl then. */
pmx_stream *pmx_stream_create(const pmx_stream_ops *ops, void *impl);

#endif /* PMX_STREAM_IMPL_H */
