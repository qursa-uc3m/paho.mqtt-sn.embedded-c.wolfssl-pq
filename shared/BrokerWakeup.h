// SPDX-License-Identifier: EPL-2.0 OR BSD-3-Clause
#pragma once
#include "MQTTSNGWProcess.h"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/select.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/eventfd.h>
#endif

namespace MQTTSNGW
{
// One reader. Notifications only invalidate the descriptor snapshot. A
// notification sent before select remains readable and bursts coalesce.
class BrokerWakeup
{
    int fd = -1;
public:
    BrokerWakeup() = default;
    BrokerWakeup(const BrokerWakeup&) = delete;
    BrokerWakeup& operator=(const BrokerWakeup&) = delete;
    ~BrokerWakeup() { if (fd >= 0) ::close(fd); }

    void initialize()
    {
        const char* mode = std::getenv("MQTTSN_BROKER_WAKEUP");
        if (mode && std::strcmp(mode, "poll") == 0)
            return;
#ifdef __linux__
        if (!mode || std::strcmp(mode, "eventfd") == 0)
        {
            fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
            if (fd < 0 || fd >= FD_SETSIZE)
                throw Exception("Cannot allocate broker wakeup descriptor", fd < 0 ? errno : EMFILE);
            return;
        }
#else
        if (!mode)
            return;
#endif
        throw Exception("Unsupported MQTTSN_BROKER_WAKEUP", EINVAL);
    }

    int descriptor() const { return fd; }

    void notify() const
    {
#ifdef __linux__
        if (fd < 0)
            return;
        while (eventfd_write(fd, 1) < 0)
        {
            if (errno == EAGAIN) // Already readable.
                return;
            if (errno != EINTR)
                throw Exception("Broker wakeup failed", errno);
        }
#endif
    }

    bool changed(fd_set& ready) const
    {
#ifdef __linux__
        if (fd >= 0 && FD_ISSET(fd, &ready))
        {
            eventfd_t count;
            while (eventfd_read(fd, &count) < 0)
            {
                if (errno == EAGAIN)
                    break;
                if (errno != EINTR)
                    throw Exception("Broker wakeup read failed", errno);
            }
            return true;
        }
#endif
        return false;
    }
};
}
