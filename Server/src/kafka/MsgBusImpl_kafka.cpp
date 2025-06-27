/*
 * Copyright (c) 2013-2016 Cisco Systems, Inc. and others.  All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v1.0 which accompanies this distribution,
 * and is available at http://www.eclipse.org/legal/epl-v10.html
 *
 */
#include <cstdlib>
#include <cstring>
#include <iostream>

#include <cinttypes>

#include <librdkafka/rdkafkacpp.h>
#include <netdb.h>
#include <unistd.h>

#include <thread>
#include <arpa/inet.h>

#include "MsgBusImpl_kafka.h"
#include "KafkaEventCallback.h"
#include "KafkaDeliveryReportCallback.h"
#include "KafkaTopicSelector.h"

#include <boost/algorithm/string/replace.hpp>
#include <nlohmann/json.hpp> // Added for JSON serialization

#include <librdkafka/rdkafka.h>


#include "md5.h"

using namespace std;

/******************************************************************//**
 * \brief This function will initialize and connect to Kafka.
 *
 * \details It is expected that this class will start off with a new connection.
 *
 *  \param [in] logPtr      Pointer to Logger instance
 *  \param [in] cfg         Pointer to the config instance
 *  \param [in] c_hash_id   Collector Hash ID
 ********************************************************************/
msgBus_kafka::msgBus_kafka(Logger *logPtr, Config *cfg, u_char *c_hash_id) {
    logger = logPtr;

    producer_buf = new unsigned char[MSGBUS_WORKING_BUF_SIZE];
    prep_buf = new char[MSGBUS_WORKING_BUF_SIZE];

    hash_toStr(c_hash_id, collector_hash);

    isConnected = false;
    conf = RdKafka::Conf::create(RdKafka::Conf::CONF_GLOBAL);

    disableDebug();

    // TODO: Init the topic selector class

    router_seq          = 0L;
    collector_seq       = 0L;
    peer_seq            = 0L;
    base_attr_seq       = 0L;
    unicast_prefix_seq  = 0L;
    l3vpn_seq           = 0L;
    evpn_seq            = 0L;
    ls_node_seq         = 0L;
    ls_link_seq         = 0L;
    ls_prefix_seq       = 0L;
    bmp_stat_seq        = 0L;

    this->cfg           = cfg;

    // Make the connection to the server
    event_callback       = NULL;
    delivery_callback    = NULL;
    producer             = NULL;
    topicSel             = NULL;

    router_ip.assign("");
    bzero(router_hash, sizeof(router_hash));

    connect();
}

/**
 * Destructor
 */
msgBus_kafka::~msgBus_kafka() {

    SELF_DEBUG("Destroy msgBus Kafka instance");

    // Disconnect/term the router if not already done
    MsgBusInterface::obj_router r_object;
    bool router_defined = false;
    for (int i=0; i < sizeof(router_hash); i++) {
        if (router_hash[i] != 0) {
            router_defined = true;
            break;
        }
    }

    if (router_defined) {
        bzero(&r_object, sizeof(r_object));
        memcpy(r_object.hash_id, router_hash, sizeof(r_object.hash_id));
        snprintf((char *)r_object.ip_addr, sizeof(r_object.ip_addr), "%s", router_ip.c_str());
        r_object.term_reason_code = 65533;
        snprintf(r_object.term_reason_text, sizeof(r_object.term_reason_text),
                 "Connection closed");

        update_Router(r_object, msgBus_kafka::ROUTER_ACTION_TERM);
    }

    sleep(2);

    delete [] producer_buf;
    delete [] prep_buf;

    peer_list.clear();

    disconnect(500);

    delete conf;
}

/**
 * Disconnect from Kafka
 */
void msgBus_kafka::disconnect(int wait_ms) {

    if (isConnected) {
        int i = 0;
        while (producer->outq_len() > 0 and i < 30) {
            LOG_INFO("Waiting for producer to finish before disconnecting: outq=%d", producer->outq_len());
            producer->poll(500);
            i++;
        }
    }


    if (producer != NULL) producer->flush(5000);

    if (topicSel != NULL) delete topicSel;

    topicSel = NULL;

    if (producer != NULL) delete producer;
    producer = NULL;

    // suggested by librdkafka to free memory
    RdKafka::wait_destroyed(wait_ms);

    if (event_callback != NULL) delete event_callback;
    event_callback = NULL;

    if (delivery_callback != NULL) delete delivery_callback;
    delivery_callback = NULL;

    isConnected = false;
}

/**
 * Connects to Kafka broker
 */
void msgBus_kafka::connect() {
    string errstr;
    string value;
    std::ostringstream rx_bytes, tx_bytes, sess_timeout, socket_timeout;
    std::ostringstream q_buf_max_msgs, q_buf_max_kbytes, q_buf_max_ms,
		msg_send_max_retry, retry_backoff_ms;

    disconnect();

    /*
     * Configure Kafka Producer (https://kafka.apache.org/08/configuration.html)
     */
    //TODO: Add config options to change these settings

    // Disable logging of connection close/idle timeouts caused by Kafka 0.9.x (connections.max.idle.ms)
    //    See https://github.com/edenhill/librdkafka/issues/437 for more details.
    // TODO: change this when librdkafka has better handling of the idle disconnects
    value = "false";
    if (conf->set("log.connection.close", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure log.connection.close=false: %s.", errstr.c_str());
    }

    value = "true";
    if (conf->set("api.version.request", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure api.version.request=true: %s.", errstr.c_str());
    }

    // TODO: Add config for address family - default is any
    /*value = "v4";
    if (conf->set("broker.address.family", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure broker.address.family: %s.", errstr.c_str());
    }*/


    // Batch message number
    value = "100";
    if (conf->set("batch.num.messages", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure batch.num.messages for kafka: %s.", errstr.c_str());
        throw "ERROR: Failed to configure kafka batch.num.messages";
    }

    // Batch message max wait time (in ms)
    q_buf_max_ms << cfg->q_buf_max_ms;
    if (conf->set("queue.buffering.max.ms", q_buf_max_ms.str(), errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure queue.buffering.max.ms for kafka: %s.", errstr.c_str());
        throw "ERROR: Failed to configure kafka queue.buffer.max.ms";
    }


    // compression
    value = cfg->compression;
    if (conf->set("compression.codec", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure %s compression for kafka: %s.", value.c_str(), errstr.c_str());
        throw "ERROR: Failed to configure kafka compression";
    }

    // broker list
    if (conf->set("metadata.broker.list", cfg->kafka_brokers, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure broker list for kafka: %s", errstr.c_str());
        throw "ERROR: Failed to configure kafka broker list";
    }

    // Maximum transmit byte size
    tx_bytes << cfg->tx_max_bytes;
    if (conf->set("message.max.bytes", tx_bytes.str(), 
                             errstr) != RdKafka::Conf::CONF_OK) 
    {
       LOG_ERR("Failed to configure transmit max message size for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure transmit max message size";
    } 
 
    // Maximum receive byte size
    rx_bytes << cfg->rx_max_bytes;
    if (conf->set("receive.message.max.bytes", rx_bytes.str(), 
                             errstr) != RdKafka::Conf::CONF_OK)
    {
       LOG_ERR("Failed to configure receive max message size for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure receive max message size";
    }

    // Timeout for network requests
    socket_timeout << cfg->socket_timeout;
    if (conf->set("socket.timeout.ms", socket_timeout.str(), 
                             errstr) != RdKafka::Conf::CONF_OK) 
    {
       LOG_ERR("Failed to configure socket timeout for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure socket timeout ";
    } 
    
    // Maximum number of messages allowed on the producer queue 
    q_buf_max_msgs << cfg->q_buf_max_msgs;
    if (conf->set("queue.buffering.max.messages", q_buf_max_msgs.str(), 
                             errstr) != RdKafka::Conf::CONF_OK) 
    {
       LOG_ERR("Failed to configure max messages in buffer for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure max messages in buffer ";
    }

    // Maximum number of messages allowed on the producer queue
    q_buf_max_kbytes << cfg->q_buf_max_kbytes;
    if (conf->set("queue.buffering.max.kbytes", q_buf_max_kbytes.str(),
                  errstr) != RdKafka::Conf::CONF_OK)
    {
        LOG_ERR("Failed to configure max kbytes in buffer for kafka: %s",
                errstr.c_str());
        throw "ERROR: Failed to configure max kbytes in buffer ";
    }


    // How many times to retry sending a failing MessageSet
    msg_send_max_retry << cfg->msg_send_max_retry;
    if (conf->set("message.send.max.retries", msg_send_max_retry.str(), 
                             errstr) != RdKafka::Conf::CONF_OK) 
    {
       LOG_ERR("Failed to configure max retries for sending "
               "failed message for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure max retries for sending failed message";
    } 
    
    // Backoff time in ms before retrying a message send
    retry_backoff_ms << cfg->retry_backoff_ms;
    if (conf->set("retry.backoff.ms", retry_backoff_ms.str(), 
                             errstr) != RdKafka::Conf::CONF_OK) 
    {
       LOG_ERR("Failed to configure backoff time before retrying to send"
               "failed message for kafka: %s",
                               errstr.c_str());
       throw "ERROR: Failed to configure backoff time before resending"
             " failed messages ";
    } 
    
    // Register event callback
    event_callback = new KafkaEventCallback(&isConnected, logger);
    if (conf->set("event_cb", event_callback, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure kafka event callback: %s", errstr.c_str());
        throw "ERROR: Failed to configure kafka event callback";
    }

    // Register delivery report callback
    /*
    delivery_callback = new KafkaDeliveryReportCallback();

    if (conf->set("dr_cb", delivery_callback, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to configure kafka delivery report callback: %s", errstr.c_str());
        throw "ERROR: Failed to configure kafka delivery report callback";
    }
    */


    // Create producer and connect
    producer = RdKafka::Producer::create(conf, errstr);
    if (producer == NULL) {
        LOG_ERR("rtr=%s: Failed to create producer: %s", router_ip.c_str(), errstr.c_str());
        throw "ERROR: Failed to create producer";
    }

    isConnected = true;

    // Poll for a few seconds to see if there are any errors or other events
    for (int i=0; i < 10; i++) {
        producer->poll(500);
    }

    if (not isConnected) {
        LOG_ERR("rtr=%s: Failed to connect to Kafka, will try again in a few", router_ip.c_str());
        return;

    }

    /*
     * Initialize the topic selector/handler
     */
    try {
        topicSel = new KafkaTopicSelector(logger, cfg, producer);

    } catch (char const *str) {
        LOG_ERR("rtr=%s: Failed to create one or more topics, will try again in a few: err=%s", router_ip.c_str(), str);
        isConnected = false;
        return;
    }

    producer->poll(100);
}

/**
 * produce message to Kafka
 *
 * \param [in] topic_var     Topic var to use in KafkaTopicSelector::getTopic() MSGBUS_TOPIC_VAR_*
 * \param [in] msg           message to produce
 * \param [in] msg_size      Length in bytes of the message
 * \param [in] rows          Number of rows
 * \param [in] key           Hash key
 * \param [in] peer_group    Peer group name - empty/NULL if not set or used
 * \param [in] peer_asn      Peer ASN
 */
void msgBus_kafka::produce(const char *topic_var, char *msg, size_t msg_size, int rows, string key,
                           const string *peer_group, uint32_t peer_asn) {
    size_t len;
    RdKafka::Topic *topic = NULL;

    while (isConnected == false or topicSel == NULL) {
        // Do not attempt to reconnect if this is the main process (router ip is null)
        // Changed on 10/29/15 to support docker startup delay with kafka
        /*
        if (router_ip.size() <= 0) {
            return;
        }*/

        LOG_WARN("rtr=%s: Not connected to Kafka, attempting to reconnect", router_ip.c_str());
        connect();

        sleep(1);
    }

    // if topic is disabled, don't bother producing the message
    // TODO: it would be more efficient to move this check to the top of the various update_* methods, but I'm not sure which parts of these methods have side-effects that need to be preserved.
    if (!topicSel->topicEnabled(topic_var))
        return;

    char headers[256];
    len = snprintf(headers, sizeof(headers), "V: %s\nC_HASH_ID: %s\nT: %s\nL: %lu\nR: %d\n\n",
            MSGBUS_API_VERSION, collector_hash.c_str(), topic_var, msg_size, rows);

    memcpy(producer_buf, headers, len);
    memcpy(producer_buf+len, msg, msg_size);


    topic = topicSel->getTopic(topic_var, &router_group_name, peer_group, peer_asn);
    if (topic != NULL) {
        SELF_DEBUG("rtr=%s: Producing message: topic=%s key=%s, msg size = %lu", router_ip.c_str(),
                   topic->name().c_str(), key.c_str(), msg_size);

        RdKafka::ErrorCode resp = producer->produce(topic, RdKafka::Topic::PARTITION_UA,
                                                    RdKafka::Producer::RK_MSG_COPY,
                                                    producer_buf, msg_size + len,
                                                    (const std::string *) &key, NULL);
        if (resp != RdKafka::ERR_NO_ERROR) {
            if (resp == RdKafka::ERR__QUEUE_FULL) {
              producer->poll(100);
              produce(topic_var, msg, msg_size, rows, key, peer_group, peer_asn);
            } else {
              LOG_ERR("rtr=%s: Failed to produce message: %s", router_ip.c_str(), RdKafka::err2str(resp).c_str());
            }
            producer->poll(100);
        }
    } else {
        LOG_NOTICE("rtr=%s: failed to produce message because topic couldn't be found: topic=%s key=%s, msg size = %lu", router_ip.c_str(),
                   topic_var, key.c_str(), msg_size);
    }

    producer->poll(0);
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_Collector(obj_collector &c_object, collector_action_code action_code) {
    char buf[4096]; // Misc working buffer

    string ts;
    getTimestamp(c_object.timestamp_secs, c_object.timestamp_us, ts);

    char *action = const_cast<char *>("change");

    switch (action_code) {
        case COLLECTOR_ACTION_STARTED:
            action = const_cast<char *>("started");
            break;
        case COLLECTOR_ACTION_CHANGE:
            action = const_cast<char *>("change");
            break;
        case COLLECTOR_ACTION_HEARTBEAT:
            action = const_cast<char *>("heartbeat");
            break;
        case COLLECTOR_ACTION_STOPPED:
            action = const_cast<char *>("stopped");
            break;
    }

    // Create JSON object
    nlohmann::json j;
    j["Action"] = action;
    j["Sequence"] = collector_seq;
    j["Admin Id"] = c_object.admin_id;
    j["Hash"] = collector_hash; // Already a string representation of the collector's hash ID
    j["Routers"] = c_object.routers; // This is a comma or pipe delimited string as per obj_collector
    j["Router Count"] = c_object.router_count;
    j["Timestamp"] = ts;

    std::string json_str = j.dump();

    // Produce the JSON string
    // The 'produce' method's signature for msg is char*, so we use json_str.c_str()
    // However, produce method internally copies the message, so this should be safe.
    // If it didn't, we'd need to ensure json_str's lifetime.
    // The current 'produce' method calculates strlen(msg) if used directly with char*.
    // It's better to pass the correct length.
    produce(MSGBUS_TOPIC_VAR_COLLECTOR, (char *)json_str.c_str(), json_str.length(), 1, collector_hash, NULL, 0);
    produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char *)json_str.c_str(), json_str.length(), 1, collector_hash, NULL, 0); // Duplicate to splunkjson

    collector_seq++;
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_Router(obj_router &r_object, router_action_code code) {
    char buf[4096]; // Misc working buffer

    // Convert binary hash to string
    string r_hash_str;
    hash_toStr(r_object.hash_id, r_hash_str);

    bool skip_if_defined = true;

    string action = "first";

    switch (code) {
        case ROUTER_ACTION_FIRST :
            action.assign("first");
            break;

        case ROUTER_ACTION_INIT :
            skip_if_defined = false;
            action.assign("init");
            break;

        case ROUTER_ACTION_TERM:
            skip_if_defined = false;
            action.assign("term");
            bzero(router_hash, sizeof(router_hash));
            break;
    }


    // Check if we have already processed this entry, if so return
    if (skip_if_defined) {
        for (int i=0; i < sizeof(router_hash); i++) {
            if (router_hash[i] != 0)
                return;
        }
    }

    if (code != ROUTER_ACTION_TERM)
        memcpy(router_hash, r_object.hash_id, sizeof(router_hash));

    router_ip.assign((char *)r_object.ip_addr);                     // Update router IP for logging

    string descr((char *)r_object.descr);
    boost::replace_all(descr, "\n", "\\n");
    boost::replace_all(descr, "\t", " ");

    string initData(r_object.initiate_data);
    boost::replace_all(initData, "\n", "\\n");
    boost::replace_all(initData, "\t", " ");

    string termData(r_object.term_data);
    boost::replace_all(termData, "\n", "\\n");
    boost::replace_all(termData, "\t", " ");

    string ts;
    getTimestamp(r_object.timestamp_secs, r_object.timestamp_us, ts);

    // Get the hostname
    string hostname = "";
    if (strlen((char *)r_object.name) <= 0) {
        resolveIp((char *) r_object.ip_addr, hostname);
        // r_object.name is const unsigned char*, so we use hostname string directly for JSON.
        // If r_object.name needed to be updated for other purposes, it would require a cast or different handling.
    } else {
        hostname = (char*)r_object.name;
    }

    if (topicSel != NULL)
        topicSel->lookupRouterGroup(hostname, (char *)r_object.ip_addr, router_group_name);

    nlohmann::json j;
    j["Action"] = action;
    j["Sequence"] = router_seq;
    j["Name"] = hostname; // Use the resolved or existing name
    j["Hash"] = r_hash_str;
    j["IP Address"] = (char*)r_object.ip_addr;
    j["Description"] = descr; // Already has \n and \t replaced
    j["Term Code"] = r_object.term_reason_code;
    j["Term Reason"] = r_object.term_reason_text;
    j["Init Data"] = initData; // Already has \n and \t replaced
    j["Term Data"] = termData; // Already has \n and \t replaced
    j["Timestamp"] = ts;
    j["BGP-ID"] = r_object.bgp_id;

    std::string json_str = j.dump();
    produce(MSGBUS_TOPIC_VAR_ROUTER, (char*)json_str.c_str(), json_str.length(), 1, r_hash_str, NULL, 0);
    produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)json_str.c_str(), json_str.length(), 1, r_hash_str, NULL, 0); // Duplicate to splunkjson

    router_seq++;
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_Peer(obj_bgp_peer &peer, obj_peer_up_event *up, obj_peer_down_event *down, peer_action_code code) {

    char buf[4096]; // Misc working buffer

    string r_hash_str;
    hash_toStr(peer.router_hash_id, r_hash_str);

    // Generate the hash
    MD5 hash;
    unsigned char peer_type = 0;


    hash.update((unsigned char *) peer.peer_addr,
                strlen(peer.peer_addr));
    hash.update((unsigned char *) peer.peer_rd, strlen(peer.peer_rd));
    hash.update((unsigned char *)r_hash_str.c_str(), r_hash_str.length());

    if (peer.isLocRib) { // Local-RIB, include in hash to make it different
      peer_type |= 0x80;
      hash.update((unsigned char *) &peer_type, 1);
    }

    /* Note: RFC7854 doesn't indicate if PEER_UP should be sent for each flag type, such as Adj-RIB-In pre, post, ...
     *   It is assumed that only one peer up will be sent regardless of pre/post policy. Therefore,
     *   pre/post and in/out is hashed at the route monitor/mirror level.
     *
     * TODO: Change this when bis or new RFC updates 7854.
     */

    /* TODO: Uncomment once this is fixed in XR
     * Disable hashing the bgp peer ID since XR has an issue where it sends 0.0.0.0 on subsequent PEER_UP's
     *    This will be fixed in XR, but for now we can disable hashing on it.
     * To Re-enable, need to add a configuration option to support existing deployments without this in the hash
     *
    hash.update((unsigned char *) p_object.peer_bgp_id,
            strlen(p_object.peer_bgp_id));
    */

    hash.finalize();

    // Save the hash
    unsigned char *hash_raw = hash.raw_digest();
    memcpy(peer.hash_id, hash_raw, 16);
    delete[] hash_raw;

    // Convert binary hash to string
    string p_hash_str;
    hash_toStr(peer.hash_id, p_hash_str);

    bool skip_if_in_cache = true;
    bool add_to_cache = true;

    string action = "first";

    // Determine the action and if cache should be used or not - don't want to do too much in this switch block
    switch (code) {
        case PEER_ACTION_FIRST :
            action.assign("first");
            break;

        case PEER_ACTION_UP :
            skip_if_in_cache = false;
            action.assign("up");
            break;

        case PEER_ACTION_DOWN:
            skip_if_in_cache = false;
            action.assign("down");
            add_to_cache = false;

            if (peer_list.find(p_hash_str) != peer_list.end())
                peer_list.erase(p_hash_str);

            break;
    }

    // Check if we have already processed this entry, if so return
    if (skip_if_in_cache and peer_list.find(p_hash_str) != peer_list.end()) {
        return;
    }

    // Get the hostname using DNS
    string hostname;
    resolveIp(peer.peer_addr, hostname);

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    // Insert/Update map entry
    if (add_to_cache) {
        if (topicSel != NULL)
            topicSel->lookupPeerGroup(hostname, peer.peer_addr, peer.peer_as, peer_list[p_hash_str]);
    }

    // Common JSON fields
    nlohmann::json j;
    j["Action"] = action; // action string is set based on 'code' by prior logic
    j["Sequence"] = peer_seq;
    j["Hash"] = p_hash_str;
    j["Router Hash"] = r_hash_str;
    j["Name"] = hostname;
    j["Remote BGP-ID"] = peer.peer_bgp_id;
    j["Router IP"] = router_ip; // Assuming router_ip is the collector's variable for the BMP router's IP
    j["Timestamp"] = ts;
    j["Remote ASN"] = peer.peer_as;
    j["Remote IP"] = peer.peer_addr;
    j["Peer RD"] = peer.peer_rd;
    j["isL3VPN"] = peer.isL3VPN;
    j["isPrePolicy"] = peer.isPrePolicy;
    j["isIPv4"] = peer.isIPv4;
    j["isLocRib"] = peer.isLocRib;
    j["isLocRibFiltered"] = peer.isLocRibFiltered;
    j["Table Name"] = (char*)peer.table_name;


    switch (code) {
        case PEER_ACTION_FIRST :
            // No additional fields for PEER_ACTION_FIRST beyond common ones
            break;

        case PEER_ACTION_UP : {
            if (up == NULL) { // Should not happen if logic is correct, but good practice
                LOG_ERR("PEER_ACTION_UP event but up_event data is NULL for peer %s", p_hash_str.c_str());
                return;
            }

            string infoData(up->info_data);
            if (up->info_data[0] != 0) {
                boost::replace_all(infoData, "\n", "\\n");
                boost::replace_all(infoData, "\t", " ");
            }
            j["Remote Port"] = up->remote_port;
            j["Local ASN"] = up->local_asn;
            j["Local IP"] = up->local_ip;
            j["Local Port"] = up->local_port;
            j["Local BGP-ID"] = up->local_bgp_id;
            j["Info Data"] = infoData;
            j["Sent Capabilities"] = up->sent_cap;
            j["Received Capabilities"] = up->recv_cap;
            j["Remote Holddown"] = up->remote_hold_time;
            j["Local Holddown"] = up->local_hold_time;
            break;
        }
        case PEER_ACTION_DOWN: {
            if (down == NULL) { // Should not happen
                LOG_ERR("PEER_ACTION_DOWN event but down_event data is NULL for peer %s", p_hash_str.c_str());
                return;
            }
            j["BMP Reason"] = down->bmp_reason;
            j["BGP Error Code"] = down->bgp_err_code;
            j["BGP Error Subcode"] = down->bgp_err_subcode;
            j["Error Text"] = down->error_text;
            break;
        }
    }

    std::string json_str = j.dump();
    produce(MSGBUS_TOPIC_VAR_PEER, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as);
    produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson

    peer_seq++;
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_baseAttribute(obj_bgp_peer &peer, obj_path_attr &attr, base_attr_action_code code) {

    prep_buf[0] = 0;
    size_t  buf_len;                    // size of the message in buf

    string path_hash_str;
    string p_hash_str;
    string r_hash_str;
    hash_toStr(peer.hash_id, p_hash_str);
    hash_toStr(peer.router_hash_id, r_hash_str);


    // Generate the hash
    MD5 hash;

    //hash.update(path_object.peer_hash_id, HASH_SIZE);
    hash.update((unsigned char *) attr.as_path.c_str(), attr.as_path.length());
    hash.update((unsigned char *) attr.next_hop,
                strlen(attr.next_hop));
    hash.update((unsigned char *) attr.aggregator,
                strlen(attr.aggregator));
    hash.update((unsigned char *) attr.origin,
                strlen(attr.origin));
    hash.update((unsigned char *) &attr.med, sizeof(attr.med));
    hash.update((unsigned char *) &attr.local_pref,
                sizeof(attr.local_pref));

    hash.update((unsigned char *) attr.community_list.c_str(), attr.community_list.length());
    hash.update((unsigned char *) attr.ext_community_list.c_str(), attr.ext_community_list.length());
    hash.update((unsigned char *) p_hash_str.c_str(), p_hash_str.length());

    hash.finalize();

    // Save the hash
    unsigned char *hash_raw = hash.raw_digest();
    memcpy(attr.hash_id, hash_raw, 16);
    delete[] hash_raw;

    hash_toStr(attr.hash_id, path_hash_str);

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    nlohmann::json j;
    j["Action"] = "add"; // Currently, base_attr_action_code only has ADD
    j["Sequence"] = base_attr_seq;
    j["Hash"] = path_hash_str;
    j["Router Hash"] = r_hash_str;
    j["Router IP"] = router_ip;
    j["Peer Hash"] = p_hash_str;
    j["Peer IP"] = peer.peer_addr;
    j["Peer ASN"] = peer.peer_as;
    j["Timestamp"] = ts;
    j["Origin"] = attr.origin;
    j["AS Path"] = attr.as_path; // std::string
    j["AS Path Count"] = attr.as_path_count;
    j["Origin AS"] = attr.origin_as;
    j["Next Hop"] = attr.next_hop;
    j["MED"] = attr.med;
    j["Local Pref"] = attr.local_pref;
    j["Aggregator"] = attr.aggregator;
    j["Community List"] = attr.community_list; // std::string
    j["Ext Community List"] = attr.ext_community_list; // std::string
    j["Cluster List"] = attr.cluster_list; // std::string
    j["isAtomicAgg"] = attr.atomic_agg;
    j["isNextHopIPv4"] = attr.nexthop_isIPv4;
    j["Originator Id"] = attr.originator_id;
    j["Large Community List"] = attr.large_community_list; // std::string

    std::string json_str = j.dump();
    produce(MSGBUS_TOPIC_VAR_BASE_ATTRIBUTE, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as);
    produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson

    ++base_attr_seq;
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_L3Vpn(obj_bgp_peer &peer, std::vector<obj_vpn> &vpn,
                                obj_path_attr *attr, vpn_action_code code) {

    prep_buf[0] = 0;

    char    buf2[80000];                         // Second working buffer
    size_t  buf_len = 0;                         // query buffer length

    string vpn_hash_str;
    string path_hash_str;
    string p_hash_str;
    string r_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);

    if (attr != NULL)
        hash_toStr(attr->hash_id, path_hash_str);

    hash_toStr(peer.hash_id, p_hash_str);

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    // Loop through the vector array of vpn entries
    std::string final_json_payload; // Will hold all NDJSON objects

    for (size_t i = 0; i < vpn.size(); i++) {

        // Generate the hash for vpn[i].hash_id
        MD5 hash;
        hash.update((unsigned char *) vpn[i].prefix, strlen(vpn[i].prefix));
        hash.update(&vpn[i].prefix_len, sizeof(vpn[i].prefix_len));
        hash.update((unsigned char *) vpn[i].rd_administrator_subfield.c_str(),
                    vpn[i].rd_administrator_subfield.length());
        hash.update((unsigned char *) vpn[i].rd_assigned_number.c_str(),
                    vpn[i].rd_assigned_number.length());
        hash.update((unsigned char *) p_hash_str.c_str(), p_hash_str.length());
        if (vpn[i].path_id > 0)
            hash.update((unsigned char *)&vpn[i].path_id, sizeof(vpn[i].path_id));
        if (vpn[i].labels[0] != 0) {
            char one_byte = 1;
            hash.update((unsigned char *) &one_byte, 1);
        }
        if (not (peer.isAdjIn and peer.isPrePolicy)) {
            char rib_type_hash_byte = 0;
            rib_type_hash_byte |= peer.isAdjIn ? 0 : 0x01;
            rib_type_hash_byte |= peer.isPrePolicy ? 0 : 0x02;
            hash.update((unsigned char *) &rib_type_hash_byte, 1);
        }
        hash.finalize();
        unsigned char *hash_raw = hash.raw_digest();
        memcpy(vpn[i].hash_id, hash_raw, 16);
        delete[] hash_raw;
        hash_toStr(vpn[i].hash_id, vpn_hash_str);

        // Build the JSON object
        nlohmann::json j;
        std::string current_action = (code == VPN_ACTION_ADD) ? "add" : "del";
        j["Action"] = current_action;
        j["Sequence"] = l3vpn_seq;
        j["Hash"] = vpn_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = p_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;
        j["Prefix"] = vpn[i].prefix;
        j["Length"] = vpn[i].prefix_len;
        j["isIPv4"] = (bool)vpn[i].isIPv4;
        j["Path ID"] = vpn[i].path_id;
        j["Labels"] = vpn[i].labels;
        j["isPrePolicy"] = peer.isPrePolicy;
        j["isAdjIn"] = peer.isAdjIn;

        // Construct Route Distinguisher string
        std::string rd_str = vpn[i].rd_administrator_subfield + ":" + vpn[i].rd_assigned_number;
        j["Route Distinguisher"] = rd_str;
        j["RD Type"] = vpn[i].rd_type;

        if (code == VPN_ACTION_ADD && attr != NULL) {
            j["Base Attr Hash"] = path_hash_str;
            j["Origin"] = attr->origin;
            j["AS Path"] = attr->as_path;
            j["AS Path Count"] = attr->as_path_count;
            j["Origin AS"] = attr->origin_as;
            j["Next Hop"] = attr->next_hop;
            j["MED"] = attr->med;
            j["Local Pref"] = attr->local_pref;
            j["Aggregator"] = attr->aggregator;
            j["Community List"] = attr->community_list;
            j["Ext Community List"] = attr->ext_community_list;
            j["Cluster List"] = attr->cluster_list;
            j["isAtomicAgg"] = attr->atomic_agg;
            j["isNextHopIPv4"] = attr->nexthop_isIPv4;
            j["Originator Id"] = attr->originator_id;
            j["Large Community List"] = attr->large_community_list;
        }

        final_json_payload += j.dump();
        if (i < vpn.size() - 1) {
            final_json_payload += "\n";
        }
        ++l3vpn_seq;
    }

    if (!final_json_payload.empty()) {
        produce(MSGBUS_TOPIC_VAR_L3VPN, (char*)final_json_payload.c_str(), final_json_payload.length(), vpn.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), vpn.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}


/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_eVPN(obj_bgp_peer &peer, std::vector<obj_evpn> &vpn,
                              obj_path_attr *attr, vpn_action_code code) {

    prep_buf[0] = 0;

    char    buf2[80000];                         // Second working buffer
    size_t  buf_len = 0;                         // query buffer length

    string vpn_hash_str;
    string path_hash_str;
    string p_hash_str;
    string r_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);

    if (attr != NULL)
        hash_toStr(attr->hash_id, path_hash_str);

    hash_toStr(peer.hash_id, p_hash_str);

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    // Loop through the vector array of vpn entries
    std::string final_json_payload; // Will hold all NDJSON objects

    for (size_t i = 0; i < vpn.size(); i++) {

        // Generate the hash for vpn[i].hash_id (EVPN specific hashing)
        MD5 hash;
        hash.update((unsigned char *) p_hash_str.c_str(), p_hash_str.length());
        hash.update((unsigned char *) vpn[i].mac, strlen(vpn[i].mac));
        // According to MsgBusInterface.hpp, obj_evpn has prefix, prefix_len, isIPv4 from obj_rib
        // but these are not used in the original hash for EVPN object, nor in TSV output for EVPN.
        // The hash primarily uses MAC, IP, ESI, RD.
        hash.update((unsigned char *) vpn[i].ip, strlen(vpn[i].ip));
        hash.update(&vpn[i].ip_len, sizeof(vpn[i].ip_len)); // ip_len is part of hash per docs
        hash.update((unsigned char *) vpn[i].ethernet_segment_identifier, strlen(vpn[i].ethernet_segment_identifier));
        hash.update((unsigned char *) vpn[i].rd_administrator_subfield.c_str(),
                    vpn[i].rd_administrator_subfield.length());
        hash.update((unsigned char *) vpn[i].rd_assigned_number.c_str(),
                    vpn[i].rd_assigned_number.length());
        if (vpn[i].path_id > 0) // Path ID is part of hash
            hash.update((unsigned char *)&vpn[i].path_id, sizeof(vpn[i].path_id));
        // Labels are NOT part of EVPN hash per MESSAGE_BUS_API.md for EVPN hash definition.
        // The API doc says: Hash of fields [ peer hash, mac, mac length, ip, ip length, ethernet segment id, rd admin id, rd number, path_id, 1 if has label(s) ]
        // The original code does not include labels in hash for EVPN.
        // Let's re-check the API doc for "1 if has label(s)" - it's NOT there for EVPN.
        // It IS there for L3VPN and Unicast Prefix.
        // The original code for EVPN hash does not include labels or the rib type byte.

        if (not (peer.isAdjIn and peer.isPrePolicy)) {
            // This rib type hashing was in unicast_prefix and L3VPN but NOT in original EVPN hashing.
            // To be consistent with original hashing, I'll omit this for EVPN.
            // char rib_type_hash_byte = 0;
            // rib_type_hash_byte |= peer.isAdjIn ? 0 : 0x01;
            // rib_type_hash_byte |= peer.isPrePolicy ? 0 : 0x02;
            // hash.update((unsigned char *) &rib_type_hash_byte, 1);
        }
        hash.finalize();
        unsigned char *hash_raw = hash.raw_digest();
        memcpy(vpn[i].hash_id, hash_raw, 16);
        delete[] hash_raw;
        hash_toStr(vpn[i].hash_id, vpn_hash_str);

        // Build the JSON object
        nlohmann::json j;
        std::string current_action = (code == VPN_ACTION_ADD) ? "add" : "del";
        j["Action"] = current_action;
        j["Sequence"] = evpn_seq;
        j["Hash"] = vpn_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = p_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;

        // obj_rib fields (though not all are typically primary identifiers for EVPN routes like MAC routes)
        // Not explicitly in TSV output for EVPN, but struct obj_evpn inherits obj_rib.
        // MESSAGE_BUS_API.md for EVPN object does not list Prefix/Length/isIPv4 from obj_rib.
        // I will omit them to match the TSV and API doc for EVPN.

        j["Path ID"] = vpn[i].path_id;
        // Labels are also not in EVPN TSV or API doc for EVPN object fields.
        // j["Labels"] = vpn[i].labels;
        j["isPrePolicy"] = peer.isPrePolicy; // This is a peer-level attribute.
        j["isAdjIn"] = peer.isAdjIn;         // This is a peer-level attribute.

        std::string rd_str = vpn[i].rd_administrator_subfield + ":" + vpn[i].rd_assigned_number;
        j["Route Distinguisher"] = rd_str;
        j["RD Type"] = vpn[i].rd_type;

        // EVPN specific fields
        j["Originating Router IP Len"] = vpn[i].originating_router_ip_len;
        j["Originating Router IP"] = vpn[i].originating_router_ip;
        j["Ethernet Segment Identifier"] = vpn[i].ethernet_segment_identifier;
        j["Ethernet Tag ID Hex"] = vpn[i].ethernet_tag_id_hex;
        j["MAC Len"] = vpn[i].mac_len;
        j["MAC"] = vpn[i].mac;
        j["IP Len"] = vpn[i].ip_len;
        j["IP"] = vpn[i].ip; // IP address associated with the MAC
        j["MPLS Label 1"] = vpn[i].mpls_label_1;
        j["MPLS Label 2"] = vpn[i].mpls_label_2;

        if (code == VPN_ACTION_ADD && attr != NULL) {
            j["Base Attr Hash"] = path_hash_str;
            j["Origin"] = attr->origin;
            j["AS Path"] = attr->as_path;
            j["AS Path Count"] = attr->as_path_count;
            j["Origin AS"] = attr->origin_as;
            j["Next Hop"] = attr->next_hop;
            j["MED"] = attr->med;
            j["Local Pref"] = attr->local_pref;
            j["Aggregator"] = attr->aggregator;
            j["Community List"] = attr->community_list;
            j["Ext Community List"] = attr->ext_community_list;
            j["Cluster List"] = attr->cluster_list;
            j["isAtomicAgg"] = attr->atomic_agg;
            j["isNextHopIPv4"] = attr->nexthop_isIPv4;
            j["Originator Id"] = attr->originator_id;
            j["Large Community List"] = attr->large_community_list;
        }

        final_json_payload += j.dump();
        if (i < vpn.size() - 1) {
            final_json_payload += "\n";
        }
        ++evpn_seq;
    }

    if (!final_json_payload.empty()) {
        produce(MSGBUS_TOPIC_VAR_EVPN, (char*)final_json_payload.c_str(), final_json_payload.length(), vpn.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), vpn.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}


/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_unicastPrefix(obj_bgp_peer &peer, std::vector<obj_rib> &rib,
                                        obj_path_attr *attr, unicast_prefix_action_code code) {
    //bzero(prep_buf, MSGBUS_WORKING_BUF_SIZE);
    prep_buf[0] = 0;

    char    buf2[80000];                         // Second working buffer
    size_t  buf_len = 0;                         // query buffer length

    string rib_hash_str;
    string path_hash_str;
    string p_hash_str;
    string r_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);

    if (attr != NULL)
        hash_toStr(attr->hash_id, path_hash_str);

    hash_toStr(peer.hash_id, p_hash_str);

    string action = "add";
    switch (code) {
        case UNICAST_PREFIX_ACTION_ADD:
            action = "add";
            break;
        case UNICAST_PREFIX_ACTION_DEL:
            action = "del";
            break;
    }

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    // Loop through the vector array of rib entries
    std::string final_json_payload; // Will hold all NDJSON objects

    for (size_t i = 0; i < rib.size(); i++) {

        // Generate the hash for rib[i].hash_id
        MD5 hash;
        hash.update((unsigned char *) rib[i].prefix, strlen(rib[i].prefix));
        hash.update(&rib[i].prefix_len, sizeof(rib[i].prefix_len));
        hash.update((unsigned char *) p_hash_str.c_str(), p_hash_str.length());
        if (rib[i].path_id > 0)
            hash.update((unsigned char *)&rib[i].path_id, sizeof(rib[i].path_id));
        if (rib[i].labels[0] != 0) {
            char one_byte = 1;
            hash.update((unsigned char *) &one_byte, 1);
        }
        if (not (peer.isAdjIn and peer.isPrePolicy)) {
            char rib_type_hash_byte = 0;
            rib_type_hash_byte |= peer.isAdjIn ? 0 : 0x01;
            rib_type_hash_byte |= peer.isPrePolicy ? 0 : 0x02;
            hash.update((unsigned char *) &rib_type_hash_byte, 1);
        }
        hash.finalize();
        unsigned char *hash_raw = hash.raw_digest();
        memcpy(rib[i].hash_id, hash_raw, 16);
        delete[] hash_raw;
        hash_toStr(rib[i].hash_id, rib_hash_str);

        // Build the JSON object for the current RIB entry
        nlohmann::json j;
        j["Action"] = action.c_str();
        j["Sequence"] = unicast_prefix_seq;
        j["Hash"] = rib_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = p_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;
        j["Prefix"] = rib[i].prefix;
        j["Length"] = rib[i].prefix_len;
        j["isIPv4"] = (bool)rib[i].isIPv4; // Cast u_char to bool
        j["Path ID"] = rib[i].path_id;
        j["Labels"] = rib[i].labels;
        j["isPrePolicy"] = peer.isPrePolicy;
        j["isAdjIn"] = peer.isAdjIn;

        if (code == UNICAST_PREFIX_ACTION_ADD && attr != NULL) {
            j["Base Attr Hash"] = path_hash_str;
            j["Origin"] = attr->origin;
            j["AS Path"] = attr->as_path;
            j["AS Path Count"] = attr->as_path_count;
            j["Origin AS"] = attr->origin_as;
            j["Next Hop"] = attr->next_hop;
            j["MED"] = attr->med;
            j["Local Pref"] = attr->local_pref;
            j["Aggregator"] = attr->aggregator;
            j["Community List"] = attr->community_list;
            j["Ext Community List"] = attr->ext_community_list;
            j["Cluster List"] = attr->cluster_list;
            j["isAtomicAgg"] = attr->atomic_agg;
            j["isNextHopIPv4"] = attr->nexthop_isIPv4;
            j["Originator Id"] = attr->originator_id;
            j["Large Community List"] = attr->large_community_list;
        } else {
            // For DEL action, or if attr is NULL for ADD, these fields are omitted or set to null/empty.
            // To match TSV behavior where they are simply not there for DEL:
            if (code == UNICAST_PREFIX_ACTION_DEL) {
                 // Explicitly set to null or omit. Omitting is cleaner for JSON.
                 // For fields that were present in TSV as empty strings for DEL, we can add them as empty or null.
                 // Based on the TSV snprintf for DEL, many attribute fields are just not printed.
                 // Base Attr Hash is not printed for DEL.
            }
        }

        final_json_payload += j.dump();
        if (i < rib.size() - 1) {
            final_json_payload += "\n"; // Newline delimiter for NDJSON
        }

        ++unicast_prefix_seq;
	++ribSeq; // Assuming ribSeq is a global sequence for all RIB updates across types.
    }

    if (!final_json_payload.empty()) {
        produce(MSGBUS_TOPIC_VAR_UNICAST_PREFIX, (char*)final_json_payload.c_str(), final_json_payload.length(), rib.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), rib.size(), p_hash_str,
                &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::add_StatReport(obj_bgp_peer &peer, obj_stats_report &stats) {
    char buf[4096];                 // Misc working buffer

    // Build the query
    string p_hash_str;
    string r_hash_str;
    hash_toStr(peer.hash_id, p_hash_str);
    hash_toStr(peer.router_hash_id, r_hash_str);

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    nlohmann::json j;
    j["Action"] = "add";
    j["Sequence"] = bmp_stat_seq;
    j["Router Hash"] = r_hash_str;
    j["Router IP"] = router_ip;
    j["Peer Hash"] = p_hash_str;
    j["Peer IP"] = peer.peer_addr;
    j["Peer ASN"] = peer.peer_as;
    j["Timestamp"] = ts;
    j["Prefixes Rejected"] = stats.prefixes_rej;
    j["Known Dup Prefixes"] = stats.known_dup_prefixes;
    j["Known Dup Withdraws"] = stats.known_dup_withdraws;
    j["Invalid Cluster List"] = stats.invalid_cluster_list;
    j["Invalid As Path"] = stats.invalid_as_path_loop; // Key from API doc, value from struct
    j["Invalid Originator Id"] = stats.invalid_originator_id;
    j["Invalid As Confed"] = stats.invalid_as_confed_loop; // Key from API doc "Invalid As Confed Loop" - using shorter form from TSV
    // Using API doc field names for these as they are more descriptive
    j["Prefixes Pre-Policy"] = stats.routes_adj_rib_in;
    j["Prefixes Post-Policy"] = stats.routes_loc_rib;


    std::string json_str = j.dump();
    produce(MSGBUS_TOPIC_VAR_BMP_STAT, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as);
    produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)json_str.c_str(), json_str.length(), 1, p_hash_str, &peer_list[p_hash_str], peer.peer_as); // Duplicate to splunkjson
    ++bmp_stat_seq;
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_LsNode(obj_bgp_peer &peer, obj_path_attr &attr, std::list<MsgBusInterface::obj_ls_node> &nodes,
                                  ls_action_code code) {
    bzero(prep_buf, MSGBUS_WORKING_BUF_SIZE);

    char    buf2[8192];                          // Second working buffer
    int     buf_len = 0;                         // query buffer length
    int     i;

    string hash_str;
    string r_hash_str;
    string path_hash_str;
    string peer_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);
    hash_toStr(attr.hash_id, path_hash_str);
    hash_toStr(peer.hash_id, peer_hash_str);

    string action = "add";
    switch (code) {
        case LS_ACTION_ADD:
            action = "add";
            break;
        case LS_ACTION_DEL:
            action = "del";
            break;
    }

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    char igp_router_id[46];
    char router_id[46];
    char ospf_area_id[16] = {0};
    char isis_area_id[32] = {0};
    char dr[16];

    // Loop through the list of entries
    std::string final_json_payload; // Will hold all NDJSON objects
    int rows = 0;

    for (std::list<MsgBusInterface::obj_ls_node>::iterator it = nodes.begin();
            it != nodes.end(); it++) {
        ++rows;
        MsgBusInterface::obj_ls_node &node = (*it);

        hash_toStr(node.hash_id, hash_str);

        // Temporary buffers for formatted strings
        char current_igp_router_id_str[46];
        char current_router_id_str[46];
        char current_ospf_area_id_str[16] = {0};
        char current_isis_area_id_str[32] = {0};
        char current_node_name_str[255]; // To store resolved hostname or original name
        strncpy(current_node_name_str, (char*)node.name, sizeof(current_node_name_str)-1);
        current_node_name_str[sizeof(current_node_name_str)-1] = '\0';


        if (node.isIPv4) { // Assuming node.isIPv4 refers to the Router ID AFI. The API doc is a bit ambiguous here.
            inet_ntop(PF_INET, node.router_id, current_router_id_str, sizeof(current_router_id_str));
        } else {
            inet_ntop(PF_INET6, node.router_id, current_router_id_str, sizeof(current_router_id_str));
        }

        if (!strcmp(node.protocol, "OSPFv3") || !strcmp(node.protocol, "OSPFv2") ) {
            bzero(current_isis_area_id_str, sizeof(current_isis_area_id_str));
            bzero(current_igp_router_id_str, sizeof(current_igp_router_id_str));

            inet_ntop(PF_INET, node.igp_router_id, current_igp_router_id_str, sizeof(current_igp_router_id_str));

            // Resolve hostname for OSPF if node.name is empty
            // The original code modifies node.name, here we use a temporary string if name is resolved.
            if (current_node_name_str[0] == '\0') {
                string hostname_tmp;
                resolveIp(current_igp_router_id_str, hostname_tmp);
                strncpy(current_node_name_str, hostname_tmp.c_str(), sizeof(current_node_name_str)-1);
                current_node_name_str[sizeof(current_node_name_str)-1] = '\0';
            }

            if ((uint32_t) *(node.igp_router_id+4) != 0) { // Check for DR part
                char dr_str[16];
                inet_ntop(PF_INET, node.igp_router_id+4, dr_str, sizeof(dr_str));
                strncat(current_igp_router_id_str, "[", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, dr_str, sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, "]", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
            }
            inet_ntop(PF_INET, node.ospf_area_Id, current_ospf_area_id_str, sizeof(current_ospf_area_id_str));

        } else { // IS-IS or other
            bzero(current_ospf_area_id_str, sizeof(current_ospf_area_id_str));
            snprintf(current_igp_router_id_str, sizeof(current_igp_router_id_str),
                     "%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX",
                     node.igp_router_id[0], node.igp_router_id[1], node.igp_router_id[2], node.igp_router_id[3],
                     node.igp_router_id[4], node.igp_router_id[5], node.igp_router_id[6], node.igp_router_id[7]);

            if (node.isis_area_id[8] < sizeof(node.isis_area_id)) { // Check length byte is valid
                char temp_isis_buf[4]; // For one hex byte + dot/null
                for (i=0; i < node.isis_area_id[8]; i++) {
                    snprintf(temp_isis_buf, sizeof(temp_isis_buf), "%02hhX", node.isis_area_id[i]);
                    strncat(current_isis_area_id_str, temp_isis_buf, sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                    if (i == 0 && (node.isis_area_id[8] > 1)) // Add dot after first byte if more bytes follow
                        strncat(current_isis_area_id_str, ".", sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                }
            }
        }

        nlohmann::json j;
        j["Action"] = action.c_str();
        j["Sequence"] = ls_node_seq;
        j["Hash"] = hash_str;
        j["Base Attr Hash"] = path_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = peer_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;
        j["IGP Router Id"] = current_igp_router_id_str;
        j["Router Id"] = current_router_id_str;
        j["Routing Id"] = node.id;
        j["LS Id"] = node.bgp_ls_id; // Store as integer; was hex in TSV.
        j["Mt Id"] = (char*)node.mt_id; // Multi-Topology IDs
        j["Ospf Area Id"] = current_ospf_area_id_str;
        j["Isis Area Id"] = current_isis_area_id_str;
        j["Protocol"] = node.protocol;
        j["Flags"] = node.flags;
        j["AS Path"] = attr.as_path;
        j["Local Pref"] = attr.local_pref;
        j["MED"] = attr.med;
        j["Next Hop"] = attr.next_hop;
        j["Node Name"] = current_node_name_str;
        j["isPrePolicy"] = peer.isPrePolicy;
        j["isAdjIn"] = peer.isAdjIn;
        j["SR-Capabilities TLV"] = (char*)node.sr_capabilities_tlv;

        final_json_payload += j.dump();
        if (it != std::prev(nodes.end())) { // Check if not the last element
            final_json_payload += "\n";
        }
        ++ls_node_seq;
    }

    if (!final_json_payload.empty()) {
        produce(MSGBUS_TOPIC_VAR_LS_NODE, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str, &peer_list[peer_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str, &peer_list[peer_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_LsLink(obj_bgp_peer &peer, obj_path_attr &attr, std::list<MsgBusInterface::obj_ls_link> &links,
                                 ls_action_code code) {
    bzero(prep_buf, MSGBUS_WORKING_BUF_SIZE);

    char    buf2[8192];                          // Second working buffer
    int     buf_len = 0;                         // query buffer length
    int     i;

    string hash_str;
    string r_hash_str;
    string path_hash_str;
    string peer_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);
    hash_toStr(attr.hash_id, path_hash_str);
    hash_toStr(peer.hash_id, peer_hash_str);

    string action = "add";
    switch (code) {
        case LS_ACTION_ADD:
            action = "add";
            break;
        case LS_ACTION_DEL:
            action = "del";
            break;
    }

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    string local_node_hash_id;
    string remote_node_hash_id;

    char intf_ip[46];
    char nei_ip[46];
    char igp_router_id[46];
    char remote_igp_router_id[46];
    char router_id[46];
    char remote_router_id[46];
    char ospf_area_id[17] = {0};
    char isis_area_id[33] = {0};
    char dr[16];

    // Loop through the list of entries
    std::string final_json_payload; // Will hold all NDJSON objects
    int rows = 0;

    for (std::list<MsgBusInterface::obj_ls_link>::iterator it = links.begin();
         it != links.end(); it++) {
        ++rows;
        MsgBusInterface::obj_ls_link &link = (*it);

        // Calculate link.hash_id (this must be done before using it)
        MD5 hash;
        hash.update(link.intf_addr, sizeof(link.intf_addr));
        hash.update(link.nei_addr, sizeof(link.nei_addr));
        hash.update((unsigned char *)&link.id, sizeof(link.id));
        hash.update(link.local_node_hash_id, sizeof(link.local_node_hash_id));
        hash.update(link.remote_node_hash_id, sizeof(link.remote_node_hash_id));
        hash.update((unsigned char *)&link.local_link_id, sizeof(link.local_link_id));
        hash.update((unsigned char *)&link.remote_link_id, sizeof(link.remote_link_id));
        hash.update((unsigned char *)peer_hash_str.c_str(), peer_hash_str.length());
        hash.update((unsigned char *)&link.mt_id, sizeof(link.mt_id));
        hash.finalize();
        unsigned char *hash_bin = hash.raw_digest();
        memcpy(link.hash_id, hash_bin, 16); // link.hash_id is updated here
        delete[] hash_bin;

        hash_toStr(link.hash_id, hash_str); // Now use the updated link.hash_id
        hash_toStr(link.local_node_hash_id, local_node_hash_id);
        hash_toStr(link.remote_node_hash_id, remote_node_hash_id);

        // Temporary buffers for formatted strings
        char current_intf_ip[46];
        char current_nei_ip[46];
        char current_igp_router_id_str[46];
        char current_remote_igp_router_id_str[46];
        char current_router_id_str[46];
        char current_remote_router_id_str[46];
        char current_ospf_area_id_str[17] = {0};
        char current_isis_area_id_str[33] = {0};
        char dr_buf[16]; // For DR formatting, if needed

        int afi = link.isIPv4 ? PF_INET : PF_INET6;
        inet_ntop(afi, link.intf_addr, current_intf_ip, sizeof(current_intf_ip));
        inet_ntop(afi, link.nei_addr, current_nei_ip, sizeof(current_nei_ip));
        inet_ntop(afi, link.router_id, current_router_id_str, sizeof(current_router_id_str));
        inet_ntop(afi, link.remote_router_id, current_remote_router_id_str, sizeof(current_remote_router_id_str));

        if (!strcmp(link.protocol, "OSPFv3") || !strcmp(link.protocol, "OSPFv2") ) {
            bzero(current_isis_area_id_str, sizeof(current_isis_area_id_str));
            inet_ntop(PF_INET, link.igp_router_id, current_igp_router_id_str, sizeof(current_igp_router_id_str));
            if ((uint32_t) *(link.igp_router_id+4) != 0) { // DR for local IGP ID
                inet_ntop(PF_INET, link.igp_router_id+4, dr_buf, sizeof(dr_buf));
                strncat(current_igp_router_id_str, "[", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, dr_buf, sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, "]", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
            }
            inet_ntop(PF_INET, link.remote_igp_router_id, current_remote_igp_router_id_str, sizeof(current_remote_igp_router_id_str));
            if ((uint32_t) *(link.remote_igp_router_id+4) != 0) { // DR for remote IGP ID
                inet_ntop(PF_INET, link.remote_igp_router_id+4, dr_buf, sizeof(dr_buf));
                strncat(current_remote_igp_router_id_str, "[", sizeof(current_remote_igp_router_id_str) - strlen(current_remote_igp_router_id_str) - 1);
                strncat(current_remote_igp_router_id_str, dr_buf, sizeof(current_remote_igp_router_id_str) - strlen(current_remote_igp_router_id_str) - 1);
                strncat(current_remote_igp_router_id_str, "]", sizeof(current_remote_igp_router_id_str) - strlen(current_remote_igp_router_id_str) - 1);
            }
            inet_ntop(PF_INET, link.ospf_area_Id, current_ospf_area_id_str, sizeof(current_ospf_area_id_str));
        } else if (!strcmp(link.protocol, "IS-IS_L1") || !strcmp(link.protocol, "IS-IS_L2")) {
            bzero(current_ospf_area_id_str, sizeof(current_ospf_area_id_str));
            snprintf(current_igp_router_id_str, sizeof(current_igp_router_id_str),
                     "%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX",
                     link.igp_router_id[0], link.igp_router_id[1], link.igp_router_id[2], link.igp_router_id[3],
                     link.igp_router_id[4], link.igp_router_id[5], link.igp_router_id[6], link.igp_router_id[7]);
            if (link.isis_area_id[8] < sizeof(link.isis_area_id)) { // Use length byte
                char temp_isis_buf[4];
                for (i = 0; i < link.isis_area_id[8]; i++) {
                    snprintf(temp_isis_buf, sizeof(temp_isis_buf), "%02hhX", link.isis_area_id[i]);
                    strncat(current_isis_area_id_str, temp_isis_buf, sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                    if (i == 0 && (link.isis_area_id[8] > 1))
                        strncat(current_isis_area_id_str, ".", sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                }
            }
            snprintf(current_remote_igp_router_id_str, sizeof(current_remote_igp_router_id_str),
                     "%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX",
                     link.remote_igp_router_id[0], link.remote_igp_router_id[1], link.remote_igp_router_id[2], link.remote_igp_router_id[3],
                     link.remote_igp_router_id[4], link.remote_igp_router_id[5], link.remote_igp_router_id[6], link.remote_igp_router_id[7]);
        } else { // static, direct, epe
            current_ospf_area_id_str[0] = 0; current_isis_area_id_str[0] = 0;
            current_igp_router_id_str[0] = 0; current_remote_igp_router_id_str[0] = 0;
            // For EPE, local/remote_router_id are BGP IDs if available
            // The existing inet_ntop calls for router_id and remote_router_id handle this.
            // If local_bgp_router_id or remote_bgp_router_id were specifically for EPE BGP IDs,
            // they would need separate handling. The current code uses link.router_id and link.remote_router_id.
        }

        nlohmann::json j;
        j["Action"] = action.c_str();
        j["Sequence"] = ls_link_seq;
        j["Hash"] = hash_str;
        j["Base Attr Hash"] = path_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = peer_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;
        j["IGP Router Id"] = current_igp_router_id_str;
        j["Router Id"] = current_router_id_str;
        j["Routing Id"] = link.id;
        j["LS Id"] = link.bgp_ls_id;
        j["Ospf Area Id"] = current_ospf_area_id_str;
        j["Isis Area Id"] = current_isis_area_id_str;
        j["Protocol"] = link.protocol;
        j["AS Path"] = attr.as_path;
        j["Local Pref"] = attr.local_pref;
        j["MED"] = attr.med;
        j["Next Hop"] = attr.next_hop;
        j["Mt Id"] = link.mt_id; // Store as integer, was hex in TSV
        j["Local Link Id"] = link.local_link_id;
        j["Remote Link Id"] = link.remote_link_id;
        j["Interface IP"] = current_intf_ip;
        j["Neighbor IP"] = current_nei_ip;
        j["IGP Metric"] = link.igp_metric;
        j["Admin Group"] = link.admin_group;
        j["Max Link BW"] = link.max_link_bw;
        j["Max Resv BW"] = link.max_resv_bw;
        j["Unreserved BW"] = link.unreserved_bw;
        j["TE Default Metric"] = link.te_def_metric;
        j["Link Protection"] = link.protection_type;
        j["MPLS Proto Mask"] = link.mpls_proto_mask;
        j["SRLG"] = link.srlg;
        j["Link Name"] = (char*)link.name;
        j["Remote Node Hash"] = remote_node_hash_id;
        j["Local Node Hash"] = local_node_hash_id;
        j["Remote IGP Router Id"] = current_remote_igp_router_id_str;
        j["Remote Router Id"] = current_remote_router_id_str;
        j["Local Node ASN"] = link.local_node_asn;
        j["Remote Node ASN"] = link.remote_node_asn;
        j["EPE Peer Node SID"] = (char*)link.peer_node_sid;
        j["isPrePolicy"] = peer.isPrePolicy;
        j["isAdjIn"] = peer.isAdjIn;
        j["Adjacency Segment Identifier"] = (char*)link.peer_adj_sid;

        final_json_payload += j.dump();
        if (it != std::prev(links.end())) {
            final_json_payload += "\n";
        }
        ++ls_link_seq;
    }

    if (!final_json_payload.empty()) {
        produce(MSGBUS_TOPIC_VAR_LS_LINK, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str,
                &peer_list[peer_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str,
                &peer_list[peer_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 */
void msgBus_kafka::update_LsPrefix(obj_bgp_peer &peer, obj_path_attr &attr, std::list<MsgBusInterface::obj_ls_prefix> &prefixes,
                                   ls_action_code code) {
    bzero(prep_buf, MSGBUS_WORKING_BUF_SIZE);

    char    buf2[8192];                          // Second working buffer
    int     buf_len = 0;                         // query buffer length
    int     i;

    string hash_str;
    string r_hash_str;
    string path_hash_str;
    string peer_hash_str;

    hash_toStr(peer.router_hash_id, r_hash_str);
    hash_toStr(attr.hash_id, path_hash_str);
    hash_toStr(peer.hash_id, peer_hash_str);

    string action = "add";
    switch (code) {
        case LS_ACTION_ADD:
            action = "add";
            break;
        case LS_ACTION_DEL:
            action = "del";
            break;
    }

    string ts;
    getTimestamp(peer.timestamp_secs, peer.timestamp_us, ts);

    string local_node_hash_id;

    char intf_ip[46];
    char nei_ip[46];
    char igp_router_id[46];
    char router_id[46];
    char ospf_fwd_addr[46];
    char prefix_ip[46];
    char ospf_area_id[16] = {0};
    char isis_area_id[32] = {0};
    char dr[16];

    // Loop through the list of entries
    std::string final_json_payload; // Will hold all NDJSON objects
    int rows = 0;

    for (std::list<MsgBusInterface::obj_ls_prefix>::iterator it = prefixes.begin();
         it != prefixes.end(); it++) {
        ++rows;
        MsgBusInterface::obj_ls_prefix &prefix = (*it);

        // Calculate prefix.hash_id
        MD5 hash;
        hash.update(prefix.prefix_bin, sizeof(prefix.prefix_bin)); // Uses prefix_bin for hash
        hash.update(&prefix.prefix_len, 1);
        hash.update((unsigned char *)&prefix.id, sizeof(prefix.id));
        hash.update(prefix.local_node_hash_id, sizeof(prefix.local_node_hash_id));
        // The original TSV code hashes on sizeof(prefix.ospf_route_type) which is 32, not strlen.
        // This could be problematic if it's not always null-terminated or consistently filled.
        // For consistency with original hash, I'll use sizeof().
        hash.update((unsigned char *)prefix.ospf_route_type, sizeof(prefix.ospf_route_type));
        hash.update((unsigned char *)&prefix.mt_id, sizeof(prefix.mt_id));
        hash.finalize();
        unsigned char *hash_bin = hash.raw_digest();
        memcpy(prefix.hash_id, hash_bin, 16); // prefix.hash_id updated here
        delete[] hash_bin;

        hash_toStr(prefix.hash_id, hash_str); // Use updated prefix.hash_id
        hash_toStr(prefix.local_node_hash_id, local_node_hash_id);

        // Temporary buffers for formatted strings
        char current_intf_ip[46]; // Though not used in ls_prefix TSV/JSON
        char current_nei_ip[46];  // Though not used in ls_prefix TSV/JSON
        char current_igp_router_id_str[46];
        char current_router_id_str[46];
        char current_ospf_fwd_addr_str[46];
        char current_prefix_ip_str[46];
        char current_ospf_area_id_str[16] = {0};
        char current_isis_area_id_str[32] = {0};
        char dr_buf[16]; // For DR formatting

        // Fields like intf_addr and nei_addr are in obj_ls_prefix struct but not in MESSAGE_BUS_API.md for ls_prefix
        // and not used in the original snprintf for ls_prefix. So, skipping their formatting.

        if (prefix.isIPv4) {
            inet_ntop(PF_INET, prefix.ospf_fwd_addr, current_ospf_fwd_addr_str, sizeof(current_ospf_fwd_addr_str));
            inet_ntop(PF_INET, prefix.prefix_bin, current_prefix_ip_str, sizeof(current_prefix_ip_str));
            inet_ntop(PF_INET, prefix.router_id, current_router_id_str, sizeof(current_router_id_str));
        } else {
            inet_ntop(PF_INET6, prefix.ospf_fwd_addr, current_ospf_fwd_addr_str, sizeof(current_ospf_fwd_addr_str));
            inet_ntop(PF_INET6, prefix.prefix_bin, current_prefix_ip_str, sizeof(current_prefix_ip_str));
            inet_ntop(PF_INET6, prefix.router_id, current_router_id_str, sizeof(current_router_id_str));
        }

        if (!strcmp(prefix.protocol, "OSPFv3") || !strcmp(prefix.protocol, "OSPFv2") ) {
            bzero(current_isis_area_id_str, sizeof(current_isis_area_id_str));
            inet_ntop(PF_INET, prefix.igp_router_id, current_igp_router_id_str, sizeof(current_igp_router_id_str));
            if ((uint32_t) *(prefix.igp_router_id+4) != 0) { // DR part
                inet_ntop(PF_INET, prefix.igp_router_id+4, dr_buf, sizeof(dr_buf));
                strncat(current_igp_router_id_str, "[", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, dr_buf, sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
                strncat(current_igp_router_id_str, "]", sizeof(current_igp_router_id_str) - strlen(current_igp_router_id_str) - 1);
            }
            inet_ntop(PF_INET, prefix.ospf_area_Id, current_ospf_area_id_str, sizeof(current_ospf_area_id_str));
        } else { // IS-IS or other
            bzero(current_ospf_area_id_str, sizeof(current_ospf_area_id_str));
            snprintf(current_igp_router_id_str, sizeof(current_igp_router_id_str),
                     "%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX.%02hhX%02hhX",
                     prefix.igp_router_id[0], prefix.igp_router_id[1], prefix.igp_router_id[2], prefix.igp_router_id[3],
                     prefix.igp_router_id[4], prefix.igp_router_id[5], prefix.igp_router_id[6], prefix.igp_router_id[7]);
            if (prefix.isis_area_id[8] < sizeof(prefix.isis_area_id)) { // Check length byte
                char temp_isis_buf[4];
                for (i=0; i < prefix.isis_area_id[8]; i++) {
                    snprintf(temp_isis_buf, sizeof(temp_isis_buf), "%02hhX", prefix.isis_area_id[i]);
                    strncat(current_isis_area_id_str, temp_isis_buf, sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                    if (i == 0 && (prefix.isis_area_id[8] > 1))
                         strncat(current_isis_area_id_str, ".", sizeof(current_isis_area_id_str) - strlen(current_isis_area_id_str) -1);
                }
            }
        }

        nlohmann::json j;
        j["Action"] = action.c_str();
        j["Sequence"] = ls_prefix_seq;
        j["Hash"] = hash_str;
        j["Base Attr Hash"] = path_hash_str;
        j["Router Hash"] = r_hash_str;
        j["Router IP"] = router_ip;
        j["Peer Hash"] = peer_hash_str;
        j["Peer IP"] = peer.peer_addr;
        j["Peer ASN"] = peer.peer_as;
        j["Timestamp"] = ts;
        j["IGP Router Id"] = current_igp_router_id_str;
        j["Router Id"] = current_router_id_str;
        j["Routing Id"] = prefix.id;
        j["LS Id"] = prefix.bgp_ls_id;
        j["Ospf Area Id"] = current_ospf_area_id_str;
        j["Isis Area Id"] = current_isis_area_id_str;
        j["Protocol"] = prefix.protocol;
        j["AS Path"] = attr.as_path;
        j["Local Pref"] = attr.local_pref;
        j["MED"] = attr.med;
        j["Next Hop"] = attr.next_hop;
        j["Local Node Hash"] = local_node_hash_id;
        j["Mt Id"] = prefix.mt_id;
        j["Ospf Route Type"] = prefix.ospf_route_type;
        j["IGP Flags"] = prefix.igp_flags;
        j["Route Tag"] = prefix.route_tag;
        j["External Route Tag"] = prefix.ext_route_tag; // Store as number, was %PRIx64
        j["Ospf Forwarding Addr"] = current_ospf_fwd_addr_str;
        j["IGP Metric"] = prefix.metric;
        j["Prefix"] = current_prefix_ip_str;
        j["Prefix Length"] = prefix.prefix_len;
        j["isPrePolicy"] = peer.isPrePolicy;
        j["isAdjIn"] = peer.isAdjIn;
        j["Prefix-SID TLV"] = (char*)prefix.sid_tlv;

        final_json_payload += j.dump();
        if (it != std::prev(prefixes.end())) {
            final_json_payload += "\n";
        }
        ++ls_prefix_seq;
    }

    if(!final_json_payload.empty()){
        produce(MSGBUS_TOPIC_VAR_LS_PREFIX, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str,
                &peer_list[peer_hash_str], peer.peer_as);
        produce(MSGBUS_TOPIC_VAR_SPLUNKJSON, (char*)final_json_payload.c_str(), final_json_payload.length(), rows, peer_hash_str,
                &peer_list[peer_hash_str], peer.peer_as); // Duplicate to splunkjson
    }
}

/**
 * Abstract method Implementation - See MsgBusInterface.hpp for details
 *
 * TODO: Consolidate this to single produce method
 */
void msgBus_kafka::send_bmp_raw(u_char *r_hash, obj_bgp_peer &peer, u_char *data, size_t data_len) {
    string r_hash_str;
    string p_hash_str;
    RdKafka::Topic *topic = NULL;

    hash_toStr(peer.hash_id, p_hash_str);
    hash_toStr(r_hash, r_hash_str);

    if (data_len == 0)
        return;

    while (isConnected == false) {
        LOG_WARN("rtr=%s: Not connected to Kafka, attempting to reconnect", router_ip.c_str());
        connect();

        sleep(2);
    }

    // if topic is disabled, don't bother producing the message
    if (!topicSel->topicEnabled(MSGBUS_TOPIC_VAR_BMP_RAW))
        return;

    char headers[256];
    size_t hdr_len = snprintf(headers, sizeof(headers), "V: %s\nC_HASH_ID: %s\nR_HASH: %s\nR_IP: %s\nL: %lu\n\n",
             MSGBUS_API_VERSION, collector_hash.c_str(), r_hash_str.c_str(), router_ip.c_str(), data_len);

    memcpy(producer_buf, headers, hdr_len);
    memcpy(producer_buf+hdr_len, data, data_len);

    topic = topicSel->getTopic(MSGBUS_TOPIC_VAR_BMP_RAW, &router_group_name, &peer_list[p_hash_str], peer.peer_as);
    if (topic != NULL) {
        SELF_DEBUG("rtr=%s: Producing bmp raw message: topic=%s key=%s, msg size = %lu", router_ip.c_str(),
                   topic->name().c_str(), r_hash_str.c_str(), data_len);

        RdKafka::ErrorCode resp = producer->produce(topic, RdKafka::Topic::PARTITION_UA,
                                                    RdKafka::Producer::RK_MSG_COPY /* Copy payload */,
                                                    producer_buf, data_len + hdr_len,
                                                    (const std::string *)&r_hash_str, NULL);

        if (resp != RdKafka::ERR_NO_ERROR) {
            LOG_ERR("rtr=%s: Failed to produce bmp raw message: %s", router_ip.c_str(), RdKafka::err2str(resp).c_str());
            producer->poll(100);
        }
    }
    else {
        SELF_DEBUG("rtr=%s: failed to produce bmp raw message because topic couldn't be found: topic=%s key=%s, msg size = %lu",
                   router_ip.c_str(), MSGBUS_TOPIC_VAR_BMP_RAW, r_hash_str.c_str(), data_len);
    }

    producer->poll(0);
}

/**
* \brief Method to resolve the IP address to a hostname
*
*  \param [in]   name      String name (ip address)
*  \param [out]  hostname  String reference for hostname
*
*  \returns true if error, false if no error
*/
bool msgBus_kafka::resolveIp(string name, string &hostname) {
    addrinfo *ai;
    char host[255];

    if (!getaddrinfo(name.c_str(), NULL, NULL, &ai)) {

        if (!getnameinfo(ai->ai_addr,ai->ai_addrlen, host, sizeof(host), NULL, 0, NI_NAMEREQD)) {
            hostname.assign(host);
            LOG_INFO("resolve: %s to %s", name.c_str(), hostname.c_str());
        }

        freeaddrinfo(ai);
        return false;
    }

    return true;
}

/*
 * Enable/disable debugs
 */
void msgBus_kafka::enableDebug() {
    string value = "all";
    string errstr;

    disconnect();

    if (conf->set("debug", value, errstr) != RdKafka::Conf::CONF_OK) {
        LOG_ERR("Failed to enable debug on kafka producer confg: %s", errstr.c_str());
    }

    connect();

    debug = true;

}
void msgBus_kafka::disableDebug() {
    string errstr;
    string value = "";

    if (conf)
        conf->set("debug", value, errstr);

    debug = false;
}
