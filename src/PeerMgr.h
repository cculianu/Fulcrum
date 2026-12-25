//
// Fulcrum - A fast & nimble SPV Server for Bitcoin Cash
// Copyright (C) 2019-2026 Calin A. Culianu <calin.culianu@gmail.com>
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program (see LICENSE.txt).  If not, see
// <https://www.gnu.org/licenses/>.
//
#pragma once

#include "BlockProcTypes.h"
#include "BTC.h"
#include "Mixins.h"
#include "Mgr.h"
#include "RPC.h"
#include "ServerMisc.h"
#include "Storage.h"
#include "Version.h"

#include <QHash>
#include <QHostAddress>
#include <QList>
#include <QNetworkProxy>
#include <QSet>

struct Options;
struct PeerInfo;
class PeerClient;
class QNetworkAccessManager;
class SrvMgr;
class Storage;

using PeerInfoList = QList<PeerInfo>;

class PeerMgr : public Mgr, public IdMixin, public ThreadObjectMixin, public TimersByNameMixin, public ProcessAgainMixin
{
    Q_OBJECT
public:
    PeerMgr(const SrvMgr *, const std::shared_ptr<Storage> & , const std::shared_ptr<const Options> &);
    ~PeerMgr() override;

    void startup() noexcept(false) override; ///< may throw
    void cleanup() override;

    /// some time intervals we use, in seconds
    static constexpr double kDNSTimeout = 15.0, ///< The hostname lookup timeout for add_peer hostname verification (set to a longish value for Tor support)
                            kProcessSoonInterval = 1.0, ///< "processSoon" means in 1 second
                            kFailureRetryTime = 10. * 60., ///< the amount of time to wait before retrying failed servers (10 mins)
                            kBadPeerRetryTime = 60. * 60., ///< the amount of time to wait before retrying bad peers (60 mins)
                            kGoodPeerRefreshInterval = 30. * 60., ///< we keep refreshing known-good peers at this interval (30 mins) to make sure they are still good, and to pick up new peers from them
                            kExpireFailedPeersTime = 24. * 60. * 60, ///< we expire non-seed peers that are in the "bad" or "failed" status after 24 hours. (see PeerInfo::failureTs)
                            kBlacklistRefreshInterval = 10. * 60.; ///< we re-download the peering blacklist at this interval (10 mins)

    /// The peering blacklist used by default on BTC mainnet (same list and URL as ElectrumX). See config var `peering_blacklist_url`.
    static constexpr auto kDefaultBlacklistUrl = "https://electrum.org/blacklist.json";
    static constexpr int kBlacklistTimeoutMS = 30'000, ///< give up downloading the blacklist after this much time
                         kBlacklistMaxBytes = 1024 * 1024; ///< refuse blacklist downloads larger than this (1 MiB)

    /// Parses a peering blacklist: a JSON array of strings, each a hostname, a "*.domain.tld" wildcard, or an IP address.
    /// Returns the entries trimmed and lower-cased. Throws on malformed input.
    static QSet<QString> parseBlacklist(const QByteArray &json) noexcept(false);
    /// Returns true if a peer matches `blacklist` using the same rules as ElectrumX: the hostname itself, "*." + the last
    /// two labels of the hostname, or the peer's IP address `addr` (if not null).
    static bool isBlacklisted(const QSet<QString> &blacklist, const QString &hostName, const QHostAddress &addr);
    /// Lower-cases `host` and strips surrounding whitespace and trailing dots, for blacklist matching.
    static QString normalizeBlacklistHost(const QString &host);

    /// Used by PeerClient instances to compare the remote server's genesis hash to our own.
    QByteArray genesisHash() const { return _genesisHash; }
    QString publicHostNameForConnection(PeerClient *) const;
    /// returns a suitable features map for a given client connection
    QVariantMap makeFeaturesDict(PeerClient *) const;

    using HeightHeaderPair = std::pair<BlockHeight, Storage::Header>;
    /// Thread-safe. Called from PeerClient instances.
    /// Returns a height, block header 10 blocks in the past for querying peers (for peer verification that they are
    /// not BSV, or another fork). May return an empty optional if for some bizarre reason we are on a chain with
    /// <10 blocks.
    std::optional<HeightHeaderPair> headerToVerifyWithPeer() const;

    /// Returns a reference to the proxy in this instance.  To be used only by the PeerClient subclass.  Note the
    /// proxy may be invalid or temporarily unreachable.  Used for clients where info.isTor() is true.
    /// Not thread-safe. The returned reference is always valid, even if the object itself may be a no-op/defunct proxy.
    const QNetworkProxy & getProxy() const { return proxy; }

public slots:
    /// The various Server instances are connected to this slot (via their gotRpcAddPeer signals), connections made by SrvMgr.
    /// Also: PeerClient instances are connected to this via their gotPeersSubscribeReply signal
    void on_rpcAddPeer(const PeerInfoList &, const QHostAddress & source);
    /// Called by a signal connected to SrvMgr to tell this instance all our services are up, so it may begin searching
    /// for peers and publishing our information.
    void on_allServersStarted();

    /// Connected to SrvMgr's "kickByAddress" signal. Will go through all the lists of peers (inactive, queued, connected)
    /// and either the peer entry matching the specified address and/or disconnect the peer if connected.
    void on_kickByAddress(const QHostAddress &);
    /// Connected to SrvMgr's "kickPeersWithSuffix" signal. Will go through all the lists of peers (inactive, queued, connected)
    /// and either the peer entry matching the specified hostname suffix and/or disconnect the peer if connected.
    void on_kickBySuffix(const QString &);

signals:
    /// Emitted to notify Server instances of a new peers list.  Connected to the onPeersUpdated slot in all extant Server instances.
    void updated(const PeerInfoList &);

protected:
    void on_started() override;
    void process() override;
    Stats stats() const override;

protected slots:
    void on_good(PeerClient *);
    void on_bad(PeerClient *);
    void on_connectFailed(PeerClient *);
private:
    const SrvMgr * const srvmgr; ///< SrvMgr owns us and is guaranteed to remain alive throughout our lifetime, hence the lack of a shared_ptr or other guard here.
    const std::shared_ptr<const Storage> storage; ///< from SrvMgr, read-only, for getChain() and genesisHash()
    const std::shared_ptr<const Options> options; ///< from SrvMgr that creates us.

    QByteArray _genesisHash;

    BTC::Coin coin = BTC::Coin::Unknown;

    bool hasip4 = false, hasip6 = false;

    using PeerInfoMap = QHash<QString, PeerInfo>; // hostname -> PeerInfo

    PeerInfoMap seedPeers; ///< parsed PeerInfos from servers.json or servers_testnet.json or servers_testnet4.json, etc

    void parseServersDotJson(const QString &) noexcept(false); ///< may throw

    void addPeerVerifiedSource(const PeerInfo &, const QHostAddress &resolvedAddress);

    void processSoon(bool restartTimer = false);
    void updateSoon();
    void retryFailedPeers(bool useBadMapInstead = false);
    void refreshGoodPeers();
    void detectProtocol(const QHostAddress &);
    PeerClient *newClient(const PeerInfo &);

    void fetchBlacklist(); ///< asynchronously downloads blacklistUrl, calls applyBlacklist() on success
    void applyBlacklist(QSet<QString> &&); ///< sets the new blacklist and drops all known peers that match it
    bool isBlacklisted(const PeerInfo &) const; ///< checks the peer's hostName and addr against this->blacklist

    PeerInfoMap queued, bad, failed;
    /// The subset of peers that passed verification. The updated() signal's argument is populated from this map's values.
    PeerInfoMap good;

    bool gotAllServersStartedSignal = false;

    QHash<QString, PeerClient *> clients;
    QSet<QHostAddress> peerIPAddrs; ///< in case we want to ensure IP-uniqueness of peers and reject dupes with different hostname, same IP (sybil attack defense measure)
    QNetworkProxy proxy;

    QString blacklistUrl; ///< from options or kDefaultBlacklistUrl (BTC mainnet only). Empty means: no peering blacklist.
    QSet<QString> blacklist; ///< the peering blacklist, refreshed every kBlacklistRefreshInterval. Peers matching it are never connected to nor announced.
    QNetworkAccessManager *nam = nullptr; ///< created on the first blacklist download, deleted in cleanup()
};


/// Thrown by PeerInfo::fromFeaturesMap
struct BadFeaturesMap : public Exception { using Exception::Exception; };
/// Thrown by PeerInfo::fromPeersSubscribeList
struct BadPeerList : public Exception { using Exception::Exception; };

struct PeerInfo
{
    QString hostName;
    QHostAddress addr; ///< may originally come from json or be empty -- is populated/reverified later after hostname lookup.
    quint16 ssl = 0; ///< ssl port - 0 means undefined (no port)
    quint16 tcp = 0; ///< tcp port - 0 means undefined (no port)
    Version protocolVersion; ///< may originally come from json or be empty -- is populated/reverified later after connection to peer
    bool preferSsl = false; ///< if true, when we connect, we prefer the ssl port; gets latched to true if ssl && tcp are set, and also we failed on the TCP port firt time.

    QString subversion; ///< if we actually managed to connect to the server, its subversion string e.g. "Fulcrum 1.0", or may come initially from features dict
    /// These get populated if we managed to connect to the server, or if the server's info came from  a features dictionary
    QByteArray genesisHash; ///< if known, may be empty, may come from features map
    Version protocolMin,
            protocolMax;
    QString hashFunction = ServerMisc::HashFunction; /// may also come from features map

    QString failureReason; ///< the 'failed' and 'bad' PeerInfos may have this set
    /// The timestamp of when this Peer first entered the "failed" status. Peers that have been 'failed' for longer than
    /// kExpireFailedPeersTime will be purged completely from all data structures. Only has_value for 'failed' or 'bad'
    /// peers, or peers that just came off the 'failed' or 'bad' lists but haven't yet been verified good.
    std::optional<double> failureTs;
    /// The timestamp of when this Peer entered the "good" status. These 'good' timestamps and failureTs are mutually
    /// exclusive. Peers that have lastGoodTs for >= kGoodPeerRefreshInterval end up being periodically "refreshed"
    /// (re-connected-to) to ensure they are still good.
    std::optional<double> firstGoodTs, lastGoodTs;

    void clear() { *this = PeerInfo(); }
    bool isTor() const { return hostName.endsWith(".onion", Qt::CaseInsensitive); }
    /// minimal checking that hostname is not empty and that at least an ssl or a tcp port are defined.
    bool isMinimallyValid() const { return !hostName.isEmpty() && (ssl || tcp) && hashFunction == ServerMisc::HashFunction; }
    /// only sets the failureTs if missing, otherwise does nothing.
    void setFailureTsIfNotSet() { if (!failureTs.has_value()) failureTs = Util::getTimeSecs(); firstGoodTs.reset(); lastGoodTs.reset(); }
    /// reset the failure Ts
    void setGoodTs() { failureTs.reset(); lastGoodTs = Util::getTimeSecs(); if (!firstGoodTs) firstGoodTs = lastGoodTs; }
    /// returns the age of the failureTs in seconds, if set, or an empty optional otherwise
    std::optional<double> failureAge() const { return failureTs.has_value() ? Util::getTimeSecs() - *failureTs : std::optional<double>{}; }
    /// returns the age of the lastGoodTs in seconds, if set, or an empty optional otherwise
    std::optional<double> lastGoodAge() const { return lastGoodTs.has_value() ? Util::getTimeSecs() - *lastGoodTs : std::optional<double>{}; }
    std::optional<double> firstGoodAge() const { return firstGoodTs.has_value() ? Util::getTimeSecs() - *firstGoodTs : std::optional<double>{}; }
    /// returns true if lastGoodAge() has_value and if lastGoodAge() is sufficiently old so as to need a refresh
    bool isGoodServerNeedingRefresh() const {
        auto optAge = lastGoodAge();
        return optAge && *optAge >= PeerMgr::kGoodPeerRefreshInterval;
    }

    /// Pass it the "features" map as returned by server.features. Normally only one PeerInfo will be returned, but
    /// there may be multiple in the case of .onion in the 'hosts' sub-map.  All of the hosts returned have identical
    /// members with the exception of .hostName, .ssl, and .tcp which may differ. Will never return an empty list,
    /// instead, it will throw if no servers are contained in the map. Will also throw if other minimal checks fail.
    static PeerInfoList fromFeaturesMap(const QVariantMap &m) noexcept(false); ///< NOTE: May throw BadFeaturesMap
    /// Pass it the list as you would get from a server.peers.subscribe response.  It should spit back out a
    /// list of infos, partially-filled-in, and ready to be send down the PeerMgr pipeline for connecting-to.
    static PeerInfoList fromPeersSubscribeList(const QVariantList &l) noexcept(false);

    /// Returns a map of this peer suitable for putting into the /stats endpoint map or returning via admin rpc
    QVariantMap toStatsMap() const;
};

class PeerClient : public RPC::ElectrumConnection
{
    Q_OBJECT
protected:
    /// Only PeerMgr can construct us.
    friend class ::PeerMgr;
    explicit PeerClient(bool announceSelf, const PeerInfo &info, IdMixin::Id id, PeerMgr *mgr, int maxBuffer);
public:
    ~PeerClient() override;

    void connectToPeer();

    std::optional<PeerMgr::HeightHeaderPair> headerToVerify;
    bool verified = false;
    bool wasKicked = false; ///< used by the 'kick' code to tell the rest of the system to NOT re-enqueue this peer after disconnect

    const bool announceSelf;
    PeerInfo info;

signals:
    /// connected to PeerMgr::on_bad
    void bad(PeerClient *me);
    /// connected to PeerMgr::on_good
    void good(PeerClient *me);
    /// connected to PeerMgr::on_connectFailed
    void connectFailed(PeerClient *me);
    /// connected to PeerMgr::on_rpcAddPeer
    void gotPeersSubscribeReply(const PeerInfoList &, const QHostAddress &);
    /// connected to PeerMgr -> lambda to detectProtocol() (so we learn if we have IPv6 as the app runs)
    void connectionEstablished(PeerClient *me);
protected slots:
    void handleReply(IdMixin::Id myid, RPC::BatchId, const RPC::Message & reply);
protected:
    void do_ping() override;
    void on_connected() override;
    void do_disconnect(bool graceful = false) override; ///< calls base, also does this->deleteLater

    Stats stats() const override; ///< adds more stats to base class's stats map

    PeerMgr *mgr;
private:
    /// Updates the updateable fields in this->info from the remote "features" response
    void updateInfoFromRemoteFeaturesMap(const PeerInfo &);

    static constexpr int kConnectTimeoutMS = 30'000; ///< If we fail to establish a TCP connection in this time (msec), give up.
    static constexpr auto kConnectTimerName = "+ConnectionTimeoutTimer";
    static constexpr int kVerifiedPeerWaitForAddPeerReplyTime = 10'000; ///< amount of time after a peer enters "verified" status, to wait for the add_peer reply
    static constexpr auto kVerifiedPeerWaitForAddPeerReplyTimerName = "+WaitForAddPeerTimer";
    static constexpr int kGracefulDisconnectTime = 2'000; ///< when disconnecting gracefully, wait this amount of time before calling deleteLater()
    static constexpr auto kGracefulDisconnectTimerName = "+GracefulDisconnectTimer";
};

Q_DECLARE_METATYPE(PeerInfo);
Q_DECLARE_METATYPE(PeerInfoList);
