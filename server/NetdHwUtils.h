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

#pragma once

#include <functional>
#include <string>

#include "Controllers.h"
#include "NetdConstants.h"
#include "NetworkController.h"

namespace android::net {

// An interface is considered an OEM interface if it is associated with an OEM
// network (netId in 1..50).
inline bool isOemIface(const std::string& iface,
                       const std::function<unsigned(const char*)>& getNetForIf) {
    unsigned netId = getNetForIf(iface.c_str());
    return NetworkController::isOemNetId(netId);
}

inline bool isOemIface(const std::string& iface) {
    return isOemIface(iface, [](const char* ifName) {
        return gCtls->netCtrl.getNetworkForInterface(ifName);
    });
}

inline bool isValidOtherIface(const std::string& iface) {
    return iface.starts_with(IPSEC_IFACE_PREFIX) || iface.starts_with("dummy");
}

inline bool isValidForwardingPair(const std::string& inputIfName, const std::string& outputIfName,
                                  const std::function<unsigned(const char*)>& getNetForIf) {
    bool inputOem = isOemIface(inputIfName, getNetForIf);
    bool outputOem = isOemIface(outputIfName, getNetForIf);
    if (!inputOem && !outputOem) {
        return false;
    }
    return (inputOem || isValidOtherIface(inputIfName)) &&
           (outputOem || isValidOtherIface(outputIfName));
}

inline bool isValidForwardingPair(const std::string& inputIfName, const std::string& outputIfName) {
    return isValidForwardingPair(inputIfName, outputIfName, [](const char* ifName) {
        return gCtls->netCtrl.getNetworkForInterface(ifName);
    });
}

}  // namespace android::net
