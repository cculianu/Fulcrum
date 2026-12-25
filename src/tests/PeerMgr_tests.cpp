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
#include "PeerMgr.h"
#include "Tests.h"

#include <QHostAddress>
#include <QSet>
#include <QString>

#include <exception>

TEST_SUITE(peering_blacklist)

TEST_CASE(parse) {
    const auto bl = PeerMgr::parseBlacklist(R"([" *.Bad.example ", "evil.example.org", "192.0.2.1", "2001:db8::1", ""])");
    TEST_CHECK_EQUAL(bl.size(), 4);
    TEST_CHECK(bl.contains("*.bad.example"));
    TEST_CHECK(bl.contains("evil.example.org"));
    TEST_CHECK(bl.contains("192.0.2.1"));
    TEST_CHECK(bl.contains("2001:db8::1"));
    TEST_CHECK(PeerMgr::parseBlacklist("[]").isEmpty());
    // malformed input throws, so that the caller keeps its previous list
    TEST_CHECK_THROW(PeerMgr::parseBlacklist("not json"), std::exception);
    TEST_CHECK_THROW(PeerMgr::parseBlacklist(R"({"evil.example.org": 1})"), std::exception);
    TEST_CHECK_THROW(PeerMgr::parseBlacklist(R"(["evil.example.org", 1])"), std::exception);
};

TEST_CASE(match) {
    const auto bl = PeerMgr::parseBlacklist(R"(["*.bad.example", "evil.example.org", "192.0.2.1", "2001:db8::1"])");
    const QHostAddress none;
    // exact hostname, case-insensitive
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "evil.example.org", none));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "EVIL.Example.org", none));
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "www.evil.example.org", none)); // no wildcard for this one
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "example.org", none));
    // "*." + the last two labels of the hostname
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "electrum.bad.example", none));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "a.b.c.bad.example", none));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "bad.example", none));
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "notbad.example", none));
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "bad.example.net", none));
    // IP address, either as the hostname or as the address we resolved / connected to
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "192.0.2.1", none));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "good.example.net", QHostAddress("192.0.2.1")));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "good.example.net", QHostAddress("2001:0db8:0:0:0:0:0:1")));
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "good.example.net", QHostAddress("192.0.2.2")));
    TEST_CHECK(!PeerMgr::isBlacklisted(bl, "good.example.net", none));
    // trailing dots and internationalized names
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "evil.example.org.", none));
    TEST_CHECK(PeerMgr::isBlacklisted(bl, "x.bad.example.", none));
    const auto idn = PeerMgr::parseBlacklist(QByteArray("[\"alimentosnari\u00f1o.com\", \"*.b\u00fccher.example\"]"));
    TEST_CHECK(PeerMgr::isBlacklisted(idn, "xn--alimentosnario-2nb.com", none));
    TEST_CHECK(PeerMgr::isBlacklisted(idn, "shop.xn--bcher-kva.example", none));
    // an empty blacklist matches nothing
    TEST_CHECK(!PeerMgr::isBlacklisted({}, "evil.example.org", QHostAddress("192.0.2.1")));
};

TEST_SUITE_END()
