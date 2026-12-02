#include "passphrasecache.h"

#include <QMutexLocker>
#include <cstring>

PassphraseCache::~PassphraseCache()
{
    clear();
}

void PassphraseCache::wipe(QHash<QString, QByteArray> &passphrases)
{
    for (auto it = passphrases.begin(); it != passphrases.end(); ++it)
        it.value().fill('\0');
    passphrases.clear();
}

bool PassphraseCache::copyTo(const QString &keyId, char *buf, size_t bufLen)
{
    QMutexLocker locker(&m_mutex);
    auto it = m_remembered.constFind(keyId);
    if (it == m_remembered.constEnd() || !buf || size_t(it.value().size()) >= bufLen)
        return false;
    std::memcpy(buf, it.value().constData(), size_t(it.value().size()));
    buf[it.value().size()] = '\0';
    m_used.insert(keyId);
    return true;
}

void PassphraseCache::addPending(const QString &keyId, const QByteArray &passphrase)
{
    QMutexLocker locker(&m_mutex);
    auto it = m_pending.find(keyId);
    if (it != m_pending.end())
        it.value().fill('\0');
    m_pending.insert(keyId, passphrase);
}

void PassphraseCache::commit()
{
    QMutexLocker locker(&m_mutex);
    for (auto it = m_pending.constBegin(); it != m_pending.constEnd(); ++it) {
        auto old = m_remembered.find(it.key());
        if (old != m_remembered.end())
            old.value().fill('\0');
        m_remembered.insert(it.key(), it.value());
    }
    m_pending.clear();
    m_used.clear();
}

void PassphraseCache::reject()
{
    QMutexLocker locker(&m_mutex);
    wipe(m_pending);
    for (const QString &keyId : qAsConst(m_used)) {
        auto it = m_remembered.find(keyId);
        if (it != m_remembered.end()) {
            it.value().fill('\0');
            m_remembered.erase(it);
        }
    }
    m_used.clear();
}

void PassphraseCache::clear()
{
    QMutexLocker locker(&m_mutex);
    wipe(m_pending);
    wipe(m_remembered);
    m_used.clear();
}

int PassphraseCache::size()
{
    QMutexLocker locker(&m_mutex);
    return m_remembered.size();
}

void PassphraseCache::applicationStateChanged(bool active, qint64 nowMs)
{
    bool expired = false;
    {
        QMutexLocker locker(&m_mutex);
        if (!active) {
            if (m_awaySince < 0)
                m_awaySince = nowMs;
            return;
        }
        if (m_awaySince >= 0) {
            qint64 away = nowMs - m_awaySince;
            // A clock that went backwards cannot be trusted either.
            expired = away < 0 || away > GRACE_PERIOD_MS;
        }
        m_awaySince = -1;
    }
    if (expired)
        clear();
}
