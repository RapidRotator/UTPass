#ifndef PASSPHRASECACHE_H
#define PASSPHRASECACHE_H

#include <QByteArray>
#include <QHash>
#include <QMutex>
#include <QSet>
#include <QString>
#include <QtGlobal>

/**
 * @class PassphraseCache
 * @brief Keeps key passphrases in memory while the app is in use.
 *
 * A passphrase entered by the user is first kept as pending and only
 * remembered once a decryption with it succeeds, so a mistyped passphrase is
 * never cached. Passphrases are remembered per key id and are forgotten when
 * the app has been inactive or suspended (screen off, other app in front) for
 * longer than the grace period, or when the app exits.
 *
 * All methods are thread safe: the rnp password callback runs in a job thread.
 */
class PassphraseCache
{
public:
    /** How long the app may be away before passphrases are forgotten. */
    static constexpr qint64 GRACE_PERIOD_MS = 60 * 1000;

    ~PassphraseCache();

    /**
     * @brief Copies the remembered passphrase for a key into buf, NUL terminated.
     * @return true if a passphrase was remembered for keyId and fits in buf.
     */
    bool copyTo(const QString &keyId, char *buf, size_t bufLen);

    /** @brief Keeps a passphrase entered by the user until the operation result is known. */
    void addPending(const QString &keyId, const QByteArray &passphrase);

    /** @brief The operation succeeded: remember the pending passphrases. */
    void commit();

    /** @brief The operation failed: drop pending passphrases and the remembered ones that were used. */
    void reject();

    /** @brief Forgets every passphrase. */
    void clear();

    /** @brief Number of remembered passphrases (pending ones excluded). */
    int size();

    /**
     * @brief Tracks the application state to forget passphrases after the grace period.
     * @param active Whether the application is active (in front and running).
     * @param nowMs Wall-clock time in ms. Wall-clock time is used because the
     *        monotonic clock stops while the phone is asleep.
     */
    void applicationStateChanged(bool active, qint64 nowMs);

private:
    static void wipe(QHash<QString, QByteArray> &passphrases);

    QMutex m_mutex;
    QHash<QString, QByteArray> m_remembered;
    QHash<QString, QByteArray> m_pending;
    QSet<QString> m_used;
    qint64 m_awaySince = -1;
};

#endif // PASSPHRASECACHE_H
