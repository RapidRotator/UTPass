#include <QtTest>
#include "../../plugins/Pass/passphrasecache.h"

class PassphraseCacheTest : public QObject
{
    Q_OBJECT
private slots:
    void rememberedOnlyAfterSuccess();
    void failedOperationForgetsUsedPassphrase();
    void perKey();
    void bufferTooSmall();
    void shortAbsenceKeepsPassphrase();
    void longAbsenceForgetsPassphrase();
    void clockGoingBackwardsForgetsPassphrase();

private:
    static QByteArray lookup(PassphraseCache &cache, const QString &keyId)
    {
        char buf[64];
        return cache.copyTo(keyId, buf, sizeof(buf)) ? QByteArray(buf) : QByteArray();
    }
};

void PassphraseCacheTest::rememberedOnlyAfterSuccess()
{
    PassphraseCache cache;
    cache.addPending("KEY", "typo");
    QCOMPARE(lookup(cache, "KEY"), QByteArray());
    cache.reject();
    QCOMPARE(cache.size(), 0);

    cache.addPending("KEY", "secret");
    cache.commit();
    QCOMPARE(lookup(cache, "KEY"), QByteArray("secret"));
    cache.commit();
    QCOMPARE(lookup(cache, "KEY"), QByteArray("secret"));
}

void PassphraseCacheTest::failedOperationForgetsUsedPassphrase()
{
    PassphraseCache cache;
    cache.addPending("A", "a");
    cache.addPending("B", "b");
    cache.commit();
    QCOMPARE(lookup(cache, "A"), QByteArray("a"));
    cache.reject(); // e.g. the passphrase of key A was changed meanwhile
    QCOMPARE(lookup(cache, "A"), QByteArray());
    QCOMPARE(lookup(cache, "B"), QByteArray("b"));
}

void PassphraseCacheTest::perKey()
{
    PassphraseCache cache;
    cache.addPending("A", "a");
    cache.commit();
    QCOMPARE(lookup(cache, "B"), QByteArray());
    cache.addPending("B", "b");
    cache.commit();
    QCOMPARE(lookup(cache, "A"), QByteArray("a"));
    QCOMPARE(lookup(cache, "B"), QByteArray("b"));
    cache.clear();
    QCOMPARE(cache.size(), 0);
}

void PassphraseCacheTest::bufferTooSmall()
{
    PassphraseCache cache;
    cache.addPending("KEY", "12345678");
    cache.commit();
    char buf[8];
    QVERIFY(!cache.copyTo("KEY", buf, sizeof(buf)));
    char fits[9];
    QVERIFY(cache.copyTo("KEY", fits, sizeof(fits)));
    QCOMPARE(QByteArray(fits), QByteArray("12345678"));
}

void PassphraseCacheTest::shortAbsenceKeepsPassphrase()
{
    PassphraseCache cache;
    cache.addPending("KEY", "secret");
    cache.commit();
    cache.applicationStateChanged(false, 1000);
    cache.applicationStateChanged(false, 2000); // inactive, then suspended
    cache.applicationStateChanged(true, 1000 + PassphraseCache::GRACE_PERIOD_MS);
    QCOMPARE(lookup(cache, "KEY"), QByteArray("secret"));
}

void PassphraseCacheTest::longAbsenceForgetsPassphrase()
{
    PassphraseCache cache;
    cache.addPending("KEY", "secret");
    cache.commit();
    cache.applicationStateChanged(false, 1000);
    cache.applicationStateChanged(true, 1001 + PassphraseCache::GRACE_PERIOD_MS);
    QCOMPARE(cache.size(), 0);
    // A new absence is measured from when it starts.
    cache.addPending("KEY", "secret");
    cache.commit();
    cache.applicationStateChanged(false, 500000);
    cache.applicationStateChanged(true, 500001);
    QCOMPARE(cache.size(), 1);
}

void PassphraseCacheTest::clockGoingBackwardsForgetsPassphrase()
{
    PassphraseCache cache;
    cache.addPending("KEY", "secret");
    cache.commit();
    cache.applicationStateChanged(false, 100000);
    cache.applicationStateChanged(true, 50000);
    QCOMPARE(cache.size(), 0);
}

QTEST_APPLESS_MAIN(PassphraseCacheTest)
#include "tst_passphrasecache.moc"
