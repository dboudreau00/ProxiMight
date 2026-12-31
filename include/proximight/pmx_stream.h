/*
 * pmx_stream.h: one ordered byte stream to a peer, whatever carries it.
 *
 * A plain stream owns a TCP socket. A TLS stream (pmx_tls.h) owns the stream
 * below it, which may itself be a tunnel through other proxies. Handshakes, proxy
 * chains and the relay's splice are written against this interface only, so an
 * HTTPS proxy works at any position in a chain.
 *
 * The calls do not block, and each does a bounded amount of work however much the
 * peer sends. A stream belongs to one thread at a time.
 */
#ifndef PROXIMIGHT_PMX_STREAM_H
#define PROXIMIGHT_PMX_STREAM_H

#include "proximight/pmx_net.h"

PMX_BEGIN_DECLS

typedef struct pmx_stream pmx_stream;

/* Take over a connected socket. NULL when out of memory (the socket is then
 * closed too, so there is one owner in every case). */
pmx_stream *pmx_stream_from_socket(pmx_socket s);

/* Read up to `cap` bytes. PMX_IO_OK always carries at least one. PMX_IO_EOF is
 * only a proper end: a connection that broke off is PMX_IO_FAIL. */
pmx_io pmx_stream_recv(pmx_stream *s, void *buf, size_t cap, size_t *got);

/* True when receiving can go on without any event on the socket, because bytes
 * are waiting inside. Ask this after PMX_IO_AGAIN, before waiting. */
bool pmx_stream_pending(const pmx_stream *s);

/* Take up to `len` bytes for sending. Bytes counted in *sent are the stream's
 * responsibility, though some may still wait inside it: see pmx_stream_flush. */
pmx_io pmx_stream_send(pmx_stream *s, const void *buf, size_t len, size_t *sent);

/* Push out what is waiting inside. PMX_IO_AGAIN while something is left. */
pmx_io pmx_stream_flush(pmx_stream *s);

/* Tell the peer nothing more will be sent; receiving continues. Repeat while it
 * returns PMX_IO_AGAIN. */
pmx_io pmx_stream_finish_send(pmx_stream *s);

/* Put bytes back in front of the stream, for a parser that read past its end. */
pmx_status pmx_stream_unread(pmx_stream *s, const void *data, size_t len);

/* What to wait for on pmx_stream_socket() before receiving and/or sending can
 * make progress. Includes writing whenever something is waiting inside. */
unsigned pmx_stream_wants(const pmx_stream *s, bool recv, bool send);
pmx_socket pmx_stream_socket(const pmx_stream *s);

/* Close and free. `reset` makes the peer see an error instead of a normal end. */
void pmx_stream_close(pmx_stream *s, bool reset);

/* The same, waiting as needed, for handshakes. PMX_ERR_TIMEOUT when the deadline
 * passes, PMX_ERR_STATE when cancelled, PMX_ERR_PROXY_HANDSHAKE when the peer
 * ends the connection, PMX_ERR_NET when it breaks. */
pmx_status pmx_stream_write_all(pmx_stream *s, const void *buf, size_t len,
                                const pmx_deadline *dl);
pmx_status pmx_stream_read_some(pmx_stream *s, void *buf, size_t cap, size_t *got,
                                const pmx_deadline *dl);
pmx_status pmx_stream_read_exact(pmx_stream *s, void *buf, size_t len,
                                 const pmx_deadline *dl);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_STREAM_H */
