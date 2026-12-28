package io.ashgate.android

import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException

internal data class StoreProfile(val id: String, val json: String)

internal data class StoreSnapshot(
    val profiles: List<StoreProfile> = emptyList(),
    val selectedId: String? = null,
    val apps: Set<String> = emptySet(),
)

internal interface StoreBackend {
    fun writeProfiles(profiles: List<StoreProfile>): Boolean
    fun writeProfilesAndSelected(profiles: List<StoreProfile>, selectedId: String?): Boolean
    fun writeSelected(id: String?): Boolean
    fun writeApps(apps: Set<String>): Boolean
}

internal class StoreWriteException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * In-memory snapshot + FIFO single-thread writer for encrypted preferences.
 *
 * Pure Kotlin (zero `android.*` imports). [stateLock] protects only tiny
 * in-memory copies and [ioExecutor] queue submission, never crypto or disk I/O.
 * Reads never wait on in-flight disk writes; UI writes ([select], [saveApps])
 * return immediately after updating memory and enqueueing the write in FIFO
 * order. Failed writes revert only the failed operation from [snapshot] by
 * replaying still-pending operations on top of the last [committed] state.
 */
internal class StoreWriter(
    initial: StoreSnapshot,
    private val backend: StoreBackend,
    private val ioExecutor: ExecutorService,
    private val isMainThread: () -> Boolean = { false },
    private val onAsyncWriteError: (Throwable) -> Unit = {},
) {
    private val stateLock = Any()
    private var committed = initial
    private var snapshot = initial
    private val pending = ArrayDeque<(StoreSnapshot) -> StoreSnapshot>()

    fun confirmed(): StoreSnapshot = synchronized(stateLock) { committed }

    fun profileCount(): Int = synchronized(stateLock) { committed.profiles.size }

    fun profiles(): List<String> = synchronized(stateLock) {
        snapshot.profiles.map { it.json }
    }

    fun find(id: String?): String? {
        if (id == null) return null
        return synchronized(stateLock) {
            snapshot.profiles.firstOrNull { it.id == id }?.json
        }
    }

    fun selectedId(): String? = synchronized(stateLock) {
        snapshot.selectedId
    }

    fun selected(): String? = synchronized(stateLock) {
        val id = snapshot.selectedId ?: return@synchronized null
        snapshot.profiles.firstOrNull { it.id == id }?.json
    }

    fun apps(): Set<String> = synchronized(stateLock) {
        snapshot.apps
    }

    /** Updates the in-memory selection immediately and enqueues persistence; returns the old id. */
    fun select(
        id: String?,
        onResult: ((ok: Boolean, oldSelected: String?, error: Throwable?) -> Unit)? = null,
    ): String? {
        return submitWrite(
            async = true,
            prepare = { base -> base.copy(selectedId = id) to base.selectedId },
            persist = { next, _ -> backend.writeSelected(next.selectedId) },
            onResult = onResult,
        )
    }

    /** Updates the in-memory app set immediately and enqueues persistence; returns the old count. */
    fun saveApps(
        apps: Set<String>,
        onResult: ((ok: Boolean, oldCount: Int, error: Throwable?) -> Unit)? = null,
    ): Int {
        val copy = apps.toSet()
        return submitWrite(
            async = true,
            prepare = { base -> base.copy(apps = copy) to base.apps.size },
            persist = { next, _ -> backend.writeApps(next.apps) },
            onResult = onResult,
        )
    }

    fun toggleApp(pkg: String, onResult: ((Boolean, Set<String>, Throwable?) -> Unit)? = null) =
        updateApps(onResult) { apps -> AppSelection(apps).apply { toggle(pkg) }.chosen.toSet() }

    fun removeApp(pkg: String, onResult: ((Boolean, Set<String>, Throwable?) -> Unit)? = null) =
        updateApps(onResult) { apps -> apps - pkg }

    // Replay the delta against the latest snapshot if an earlier commit fails.
    private fun updateApps(
        onResult: ((Boolean, Set<String>, Throwable?) -> Unit)?,
        transform: (Set<String>) -> Set<String>,
    ): Set<String> = submitWrite(
        async = true,
        prepare = { base ->
            val apps = transform(base.apps)
            base.copy(apps = apps) to apps.toSet()
        },
        persist = { next, _ -> backend.writeApps(next.apps) },
        onResult = onResult,
    )

    data class PutResult(
        val added: Int,
        val total: Int,
        val autoSelectedId: String?,
        val oldSelected: String? = null,
        // Exact pre-write values, including after a failed predecessor rebases this edit.
        val previous: Map<String, String> = emptyMap(),
    )

    fun putAll(
        incoming: List<StoreProfile>,
        removeDuplicateId: String? = null,
        onSuccess: ((PutResult) -> Unit)? = null,
    ): PutResult {
        if (incoming.isEmpty()) {
            val total = synchronized(stateLock) { snapshot.profiles.size }
            val res = PutResult(added = 0, total = total, autoSelectedId = null)
            onSuccess?.invoke(res)
            return res
        }
        val entries = incoming.toList()
        return submitWrite(
            async = isMainThread(),
            prepare = { base -> applyPutAll(base, entries, removeDuplicateId) },
            persist = { next, res ->
                if (res.autoSelectedId != null) backend.writeProfilesAndSelected(next.profiles, next.selectedId)
                else backend.writeProfiles(next.profiles)
            },
            onResult = { ok, result, _ -> if (ok) onSuccess?.invoke(result) },
        )
    }

    data class DeleteResult(
        val total: Int,
        val oldSelected: String?,
        val newSelected: String?,
        val selectionChanged: Boolean,
    )

    fun delete(
        id: String,
        onSuccess: ((DeleteResult) -> Unit)? = null,
    ): DeleteResult {
        return submitWrite(
            async = isMainThread(),
            prepare = { base -> applyDelete(base, id) },
            persist = { next, res ->
                if (res.selectionChanged) backend.writeProfilesAndSelected(next.profiles, next.selectedId)
                else backend.writeProfiles(next.profiles)
            },
            onResult = { ok, result, _ -> if (ok) onSuccess?.invoke(result) },
        )
    }

    private fun applyPutAll(
        base: StoreSnapshot,
        incoming: List<StoreProfile>,
        removeDuplicateId: String?,
    ): Pair<StoreSnapshot, PutResult> {
        val list = base.profiles.toMutableList()
        val before = list.size
        val positions = HashMap<String, Int>(before + incoming.size)
        list.forEachIndexed { index, profile ->
            if (profile.id !in positions) positions[profile.id] = index
        }
        val previous = HashMap<String, String>()
        for (profile in incoming) {
            val at = positions[profile.id]
            if (at == null) {
                positions[profile.id] = list.size
                list.add(profile)
            } else {
                if (at < before) previous[profile.id] = base.profiles[at].json
                list[at] = profile
            }
        }
        val added = list.size - before
        // The first incoming profile keeps the edited id. A later row of a
        // multi-line import can still use the other copy, in which case it stays.
        val removed = removeDuplicateId != null && incoming.none { it.id == removeDuplicateId } &&
            list.removeAll { it.id == removeDuplicateId }
        val transfer = removed && base.selectedId == removeDuplicateId
        val autoSelectedId = if (base.selectedId == null || transfer) incoming.first().id else null
        val next = base.copy(profiles = list.toList(), selectedId = autoSelectedId ?: base.selectedId)
        return next to PutResult(added, list.size, autoSelectedId, base.selectedId, previous)
    }

    private fun applyDelete(base: StoreSnapshot, id: String): Pair<StoreSnapshot, DeleteResult> {
        val oldSelected = base.selectedId
        val updated = base.profiles.filter { it.id != id }
        val total = updated.size
        val selectionChanged = oldSelected == id
        val newSelected = if (selectionChanged) updated.firstOrNull()?.id else oldSelected
        val next = base.copy(profiles = updated, selectedId = newSelected)
        return next to DeleteResult(
            total = total,
            oldSelected = oldSelected,
            newSelected = newSelected,
            selectionChanged = selectionChanged,
        )
    }

    // Each pending edit is evaluated once. Only a failed commit requires rebasing
    // later edits, in FIFO order, on the last successfully written snapshot.
    private fun <R> submitWrite(
        async: Boolean,
        prepare: (StoreSnapshot) -> Pair<StoreSnapshot, R>,
        persist: (StoreSnapshot, R) -> Boolean,
        onResult: ((Boolean, R, Throwable?) -> Unit)?,
    ): R {
        val optimistic: R
        val future: Future<R>
        synchronized(stateLock) {
            var change = prepare(snapshot)
            optimistic = change.second
            pending.addLast { base ->
                change = prepare(base)
                change.first
            }
            try {
                future = ioExecutor.submit<R> {
                    val (next, result) = change
                    val failure = try {
                        if (persist(next, result)) null else StoreWriteException("store commit returned false")
                    } catch (e: Exception) {
                        e
                    }
                    synchronized(stateLock) {
                        pending.removeFirst()
                        if (failure == null) committed = next
                        else snapshot = pending.fold(committed) { base, edit -> edit(base) }
                    }
                    if (failure != null) {
                        if (!async) throw failure
                        onAsyncWriteError(failure)
                    }
                    onResult?.invoke(failure == null, result, failure)
                    result
                }
            } catch (e: RejectedExecutionException) {
                pending.removeLast()
                throw e
            }
            snapshot = change.first
        }
        return if (async) optimistic else await(future)
    }

    private fun <R> await(future: Future<R>): R {
        try {
            return future.get()
        } catch (e: ExecutionException) {
            val cause = e.cause
            when (cause) {
                is Error -> throw cause
                is Exception -> throw cause
                else -> throw e
            }
        }
    }
}
