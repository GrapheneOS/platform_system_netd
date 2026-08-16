/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>
#include <string>
#include <unordered_map>

#include "NetdHwUtils.h"
#include "NetworkController.h"

namespace android {
namespace net {

TEST(NetdHwUtilsTest, IsOemNetId) {
    // Valid OEM NetIds are in [MIN_OEM_ID (1), MAX_OEM_ID (50)]
    EXPECT_TRUE(NetworkController::isOemNetId(NetworkController::MIN_OEM_ID));
    EXPECT_TRUE(NetworkController::isOemNetId(NetworkController::MAX_OEM_ID));
    EXPECT_TRUE(NetworkController::isOemNetId(25));

    // Invalid OEM NetIds
    EXPECT_FALSE(NetworkController::isOemNetId(0));
    EXPECT_FALSE(NetworkController::isOemNetId(51));
    EXPECT_FALSE(NetworkController::isOemNetId(NetworkController::LOCAL_NET_ID));
    EXPECT_FALSE(NetworkController::isOemNetId(NetworkController::DUMMY_NET_ID));
    EXPECT_FALSE(NetworkController::isOemNetId(NetworkController::UNREACHABLE_NET_ID));
    EXPECT_FALSE(NetworkController::isOemNetId(100));
}

TEST(NetdHwUtilsTest, IsValidOtherIface) {
    // IPsec interfaces should be valid other interfaces
    EXPECT_TRUE(isValidOtherIface("ipsec0"));
    EXPECT_TRUE(isValidOtherIface("ipsec1"));
    EXPECT_TRUE(isValidOtherIface("ipsec_tun"));

    // Dummy interfaces should be valid other interfaces
    EXPECT_TRUE(isValidOtherIface("dummy0"));
    EXPECT_TRUE(isValidOtherIface("dummy1"));
    EXPECT_TRUE(isValidOtherIface("dummy2"));

    // Standard / platform / vendor interfaces are not "other" interfaces
    EXPECT_FALSE(isValidOtherIface("wlan0"));
    EXPECT_FALSE(isValidOtherIface("eth0"));
    EXPECT_FALSE(isValidOtherIface("rmnet0"));
    EXPECT_FALSE(isValidOtherIface("lo"));
    EXPECT_FALSE(isValidOtherIface("v4-wlan0"));
}

TEST(NetdHwUtilsTest, IsOemIface) {
    std::unordered_map<std::string, unsigned> ifaceToNetId = {
            {"oem0", 1},       {"rmnet_data0", 50},
            {"wlan0", 100},    {"lo", NetworkController::LOCAL_NET_ID},
            {"v4-wlan0", 101}, {"unknown", 0},
    };

    auto getNetForIf = [&ifaceToNetId](const char* ifName) -> unsigned {
        auto it = ifaceToNetId.find(ifName);
        return (it != ifaceToNetId.end()) ? it->second : 0;
    };

    EXPECT_TRUE(isOemIface("oem0", getNetForIf));
    EXPECT_TRUE(isOemIface("rmnet_data0", getNetForIf));
    EXPECT_FALSE(isOemIface("wlan0", getNetForIf));
    EXPECT_FALSE(isOemIface("lo", getNetForIf));
    EXPECT_FALSE(isOemIface("v4-wlan0", getNetForIf));
    EXPECT_FALSE(isOemIface("unknown", getNetForIf));
}

TEST(NetdHwUtilsTest, IsValidForwardingPair) {
    std::unordered_map<std::string, unsigned> ifaceToNetId = {
            {"oem0", 10},
            {"oem1", 20},
            {"wlan0", 100},
            {"eth0", 101},
            {"lo", NetworkController::LOCAL_NET_ID},
    };

    auto getNetForIf = [&ifaceToNetId](const char* ifName) -> unsigned {
        auto it = ifaceToNetId.find(ifName);
        return (it != ifaceToNetId.end()) ? it->second : 0;
    };

    // Case 1: Both interfaces are OEM networks -> valid
    EXPECT_TRUE(isValidForwardingPair("oem0", "oem1", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("oem1", "oem0", getNetForIf));

    // Case 2: One interface is OEM and the other is IPsec or dummy -> valid
    EXPECT_TRUE(isValidForwardingPair("oem0", "ipsec1", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("ipsec1", "oem0", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("oem0", "dummy0", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("dummy0", "oem0", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("oem0", "dummy2", getNetForIf));
    EXPECT_TRUE(isValidForwardingPair("dummy2", "oem0", getNetForIf));

    // Case 3: One interface is OEM, but the other is non-OEM and not ipsec/dummy -> invalid
    EXPECT_FALSE(isValidForwardingPair("oem0", "wlan0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("wlan0", "oem0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("oem0", "eth0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("eth0", "oem0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("oem0", "lo", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("lo", "oem0", getNetForIf));

    // Case 4: Neither interface is an OEM network -> invalid
    EXPECT_FALSE(isValidForwardingPair("wlan0", "eth0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("ipsec1", "wlan0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("dummy0", "wlan0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("dummy2", "wlan0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("ipsec1", "dummy0", getNetForIf));
    EXPECT_FALSE(isValidForwardingPair("dummy0", "ipsec1", getNetForIf));
}

}  // namespace net
}  // namespace android
