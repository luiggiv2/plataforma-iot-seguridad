--
-- PostgreSQL database dump
--

\restrict Dx98p15yTIejLnGo9T0YpZ8vG568wRqlihlIU27QhsQIbYo7qSSaqjeneROf1ie

-- Dumped from database version 15.16 (Homebrew)
-- Dumped by pg_dump version 15.16 (Homebrew)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: alertseverity; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.alertseverity AS ENUM (
    'CRITICAL',
    'HIGH',
    'MEDIUM',
    'LOW',
    'INFO'
);


--
-- Name: alertstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.alertstatus AS ENUM (
    'ACTIVE',
    'ACKNOWLEDGED',
    'RESOLVED',
    'FALSE_POSITIVE'
);


--
-- Name: alerttype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.alerttype AS ENUM (
    'MALICIOUS_TRAFFIC',
    'ANOMALY_DETECTED',
    'VULNERABILITY_FOUND',
    'SUSPICIOUS_BEHAVIOR',
    'DEVICE_COMPROMISED',
    'POLICY_VIOLATION'
);


--
-- Name: devicestatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.devicestatus AS ENUM (
    'ACTIVE',
    'INACTIVE',
    'SUSPICIOUS',
    'BLOCKED',
    'QUARANTINED'
);


--
-- Name: notificationpriority; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.notificationpriority AS ENUM (
    'LOW',
    'MEDIUM',
    'HIGH',
    'CRITICAL'
);


--
-- Name: notificationstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.notificationstatus AS ENUM (
    'PENDING',
    'SENT',
    'FAILED',
    'DELIVERED',
    'READ'
);


--
-- Name: notificationtype; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.notificationtype AS ENUM (
    'EMAIL',
    'SMS',
    'WEBHOOK',
    'IN_APP',
    'PUSH',
    'TELEGRAM'
);


--
-- Name: reviewreason; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.reviewreason AS ENUM (
    'LOW_CONFIDENCE',
    'MODEL_DISAGREEMENT',
    'BORDERLINE_BENIGN',
    'HIGH_CONFIDENCE_MALICIOUS',
    'UNKNOWN_TRAFFIC'
);


--
-- Name: webhookstatus; Type: TYPE; Schema: public; Owner: -
--

CREATE TYPE public.webhookstatus AS ENUM (
    'ACTIVE',
    'INACTIVE',
    'FAILED',
    'SUSPENDED'
);


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: alerts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.alerts (
    id integer NOT NULL,
    alert_type public.alerttype NOT NULL,
    severity public.alertseverity NOT NULL,
    title character varying(255) NOT NULL,
    description text,
    device_id integer,
    vulnerability_id integer,
    traffic_analysis_id integer,
    status public.alertstatus NOT NULL,
    priority integer,
    acknowledged boolean,
    acknowledged_by character varying(100),
    acknowledged_at timestamp without time zone,
    resolved boolean,
    resolved_at timestamp without time zone,
    alert_metadata json,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone
);


--
-- Name: alerts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.alerts_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: alerts_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.alerts_id_seq OWNED BY public.alerts.id;


--
-- Name: api_keys; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.api_keys (
    id integer NOT NULL,
    key character varying(64) NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    owner character varying(255) NOT NULL,
    organization character varying(255),
    is_active boolean NOT NULL,
    permissions text,
    rate_limit_per_minute integer,
    rate_limit_per_hour integer,
    rate_limit_per_day integer,
    total_requests integer,
    last_used_at timestamp without time zone,
    created_at timestamp without time zone NOT NULL,
    expires_at timestamp without time zone,
    revoked_at timestamp without time zone,
    allowed_ips text
);


--
-- Name: api_keys_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.api_keys_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: api_keys_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.api_keys_id_seq OWNED BY public.api_keys.id;


--
-- Name: classification_reviews; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.classification_reviews (
    id integer NOT NULL,
    traffic_analysis_id integer,
    device_id integer,
    reason public.reviewreason NOT NULL,
    prediction_rf character varying(50),
    prediction_lgb character varying(50),
    confidence_rf double precision,
    confidence_lgb double precision,
    overall_confidence double precision,
    final_classification character varying(20) NOT NULL,
    attack_type character varying(50),
    reviewed boolean,
    reviewed_by character varying(100),
    reviewed_at timestamp without time zone,
    analyst_verdict character varying(50),
    notes text,
    review_metadata json,
    created_at timestamp without time zone NOT NULL
);


--
-- Name: classification_reviews_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.classification_reviews_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: classification_reviews_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.classification_reviews_id_seq OWNED BY public.classification_reviews.id;


--
-- Name: device_vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.device_vulnerabilities (
    id integer NOT NULL,
    device_id integer NOT NULL,
    vulnerability_id integer NOT NULL,
    status character varying(20) NOT NULL,
    detected_at timestamp without time zone NOT NULL,
    resolved_at timestamp without time zone,
    notes text
);


--
-- Name: device_vulnerabilities_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.device_vulnerabilities_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: device_vulnerabilities_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.device_vulnerabilities_id_seq OWNED BY public.device_vulnerabilities.id;


--
-- Name: devices; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.devices (
    id integer NOT NULL,
    mac_address character varying(17) NOT NULL,
    ip_address character varying(45),
    hostname character varying(255),
    device_type character varying(100),
    manufacturer character varying(255),
    model character varying(255),
    firmware_version character varying(100),
    location character varying(255),
    description text,
    first_seen timestamp without time zone NOT NULL,
    last_seen timestamp without time zone,
    status public.devicestatus NOT NULL,
    risk_score double precision,
    device_metadata json,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone
);


--
-- Name: devices_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.devices_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: devices_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.devices_id_seq OWNED BY public.devices.id;


--
-- Name: notifications; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.notifications (
    id integer NOT NULL,
    notification_type public.notificationtype NOT NULL,
    priority public.notificationpriority NOT NULL,
    title character varying(255) NOT NULL,
    message text NOT NULL,
    recipient character varying(255) NOT NULL,
    alert_id integer,
    status public.notificationstatus NOT NULL,
    extra_data text,
    attempts integer,
    max_attempts integer,
    created_at timestamp without time zone NOT NULL,
    sent_at timestamp without time zone,
    delivered_at timestamp without time zone,
    read_at timestamp without time zone,
    failed_at timestamp without time zone,
    error_message text
);


--
-- Name: notifications_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.notifications_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: notifications_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.notifications_id_seq OWNED BY public.notifications.id;


--
-- Name: recommendations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.recommendations (
    id integer NOT NULL,
    alert_id integer NOT NULL,
    device_id integer,
    vulnerability_id integer,
    recommendation_type character varying(50),
    priority integer,
    title character varying(255) NOT NULL,
    description text,
    action_items json,
    "references" json,
    status character varying(20),
    applied boolean,
    applied_at timestamp without time zone,
    completed_at timestamp without time zone,
    rec_metadata json,
    created_at timestamp without time zone NOT NULL
);


--
-- Name: recommendations_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.recommendations_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: recommendations_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.recommendations_id_seq OWNED BY public.recommendations.id;


--
-- Name: security_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.security_events (
    id integer NOT NULL,
    event_type character varying(50) NOT NULL,
    severity character varying(20),
    device_id integer,
    alert_id integer,
    description text,
    event_metadata json,
    "timestamp" timestamp without time zone NOT NULL
);


--
-- Name: security_events_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.security_events_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: security_events_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.security_events_id_seq OWNED BY public.security_events.id;


--
-- Name: traffic_analysis; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.traffic_analysis (
    id integer NOT NULL,
    device_id integer,
    "timestamp" timestamp without time zone NOT NULL,
    source_ip character varying(45),
    destination_ip character varying(45),
    protocol character varying(20),
    source_port integer,
    destination_port integer,
    packet_count integer,
    byte_count integer,
    features json,
    prediction_rf character varying(50),
    prediction_lgb character varying(50),
    prediction_confidence double precision,
    is_anomaly boolean,
    anomaly_score double precision,
    classification character varying(50),
    threat_score double precision,
    model_version character varying(50),
    analysis_metadata json,
    created_at timestamp without time zone NOT NULL
);


--
-- Name: traffic_analysis_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.traffic_analysis_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: traffic_analysis_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.traffic_analysis_id_seq OWNED BY public.traffic_analysis.id;


--
-- Name: vulnerabilities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.vulnerabilities (
    id integer NOT NULL,
    cve_id character varying(20) NOT NULL,
    description text,
    severity character varying(20),
    cvss_score double precision,
    cvss_vector character varying(255),
    published_date timestamp without time zone,
    last_modified_date timestamp without time zone,
    affected_products json,
    "references" json,
    cwe_ids json,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone
);


--
-- Name: vulnerabilities_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.vulnerabilities_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: vulnerabilities_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.vulnerabilities_id_seq OWNED BY public.vulnerabilities.id;


--
-- Name: webhooks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.webhooks (
    id integer NOT NULL,
    name character varying(255) NOT NULL,
    description text,
    url character varying(512) NOT NULL,
    events text NOT NULL,
    secret character varying(128),
    headers text,
    status public.webhookstatus NOT NULL,
    is_active boolean NOT NULL,
    max_retries integer,
    retry_delay integer,
    total_deliveries integer,
    successful_deliveries integer,
    failed_deliveries integer,
    last_delivery_at timestamp without time zone,
    last_error text,
    consecutive_failures integer,
    created_at timestamp without time zone NOT NULL,
    updated_at timestamp without time zone,
    owner character varying(255) NOT NULL
);


--
-- Name: webhooks_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

CREATE SEQUENCE public.webhooks_id_seq
    AS integer
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: webhooks_id_seq; Type: SEQUENCE OWNED BY; Schema: public; Owner: -
--

ALTER SEQUENCE public.webhooks_id_seq OWNED BY public.webhooks.id;


--
-- Name: alerts id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts ALTER COLUMN id SET DEFAULT nextval('public.alerts_id_seq'::regclass);


--
-- Name: api_keys id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys ALTER COLUMN id SET DEFAULT nextval('public.api_keys_id_seq'::regclass);


--
-- Name: classification_reviews id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.classification_reviews ALTER COLUMN id SET DEFAULT nextval('public.classification_reviews_id_seq'::regclass);


--
-- Name: device_vulnerabilities id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_vulnerabilities ALTER COLUMN id SET DEFAULT nextval('public.device_vulnerabilities_id_seq'::regclass);


--
-- Name: devices id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices ALTER COLUMN id SET DEFAULT nextval('public.devices_id_seq'::regclass);


--
-- Name: notifications id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications ALTER COLUMN id SET DEFAULT nextval('public.notifications_id_seq'::regclass);


--
-- Name: recommendations id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recommendations ALTER COLUMN id SET DEFAULT nextval('public.recommendations_id_seq'::regclass);


--
-- Name: security_events id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events ALTER COLUMN id SET DEFAULT nextval('public.security_events_id_seq'::regclass);


--
-- Name: traffic_analysis id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_analysis ALTER COLUMN id SET DEFAULT nextval('public.traffic_analysis_id_seq'::regclass);


--
-- Name: vulnerabilities id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities ALTER COLUMN id SET DEFAULT nextval('public.vulnerabilities_id_seq'::regclass);


--
-- Name: webhooks id; Type: DEFAULT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhooks ALTER COLUMN id SET DEFAULT nextval('public.webhooks_id_seq'::regclass);


--
-- Name: alerts alerts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_pkey PRIMARY KEY (id);


--
-- Name: api_keys api_keys_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.api_keys
    ADD CONSTRAINT api_keys_pkey PRIMARY KEY (id);


--
-- Name: classification_reviews classification_reviews_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.classification_reviews
    ADD CONSTRAINT classification_reviews_pkey PRIMARY KEY (id);


--
-- Name: device_vulnerabilities device_vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_vulnerabilities
    ADD CONSTRAINT device_vulnerabilities_pkey PRIMARY KEY (id);


--
-- Name: devices devices_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.devices
    ADD CONSTRAINT devices_pkey PRIMARY KEY (id);


--
-- Name: notifications notifications_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT notifications_pkey PRIMARY KEY (id);


--
-- Name: recommendations recommendations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recommendations
    ADD CONSTRAINT recommendations_pkey PRIMARY KEY (id);


--
-- Name: security_events security_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_pkey PRIMARY KEY (id);


--
-- Name: traffic_analysis traffic_analysis_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_analysis
    ADD CONSTRAINT traffic_analysis_pkey PRIMARY KEY (id);


--
-- Name: device_vulnerabilities uq_device_vulnerability; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_vulnerabilities
    ADD CONSTRAINT uq_device_vulnerability UNIQUE (device_id, vulnerability_id);


--
-- Name: vulnerabilities vulnerabilities_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.vulnerabilities
    ADD CONSTRAINT vulnerabilities_pkey PRIMARY KEY (id);


--
-- Name: webhooks webhooks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.webhooks
    ADD CONSTRAINT webhooks_pkey PRIMARY KEY (id);


--
-- Name: ix_alerts_acknowledged; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_acknowledged ON public.alerts USING btree (acknowledged);


--
-- Name: ix_alerts_alert_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_alert_type ON public.alerts USING btree (alert_type);


--
-- Name: ix_alerts_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_created_at ON public.alerts USING btree (created_at);


--
-- Name: ix_alerts_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_device_id ON public.alerts USING btree (device_id);


--
-- Name: ix_alerts_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_id ON public.alerts USING btree (id);


--
-- Name: ix_alerts_priority; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_priority ON public.alerts USING btree (priority);


--
-- Name: ix_alerts_resolved; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_resolved ON public.alerts USING btree (resolved);


--
-- Name: ix_alerts_severity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_severity ON public.alerts USING btree (severity);


--
-- Name: ix_alerts_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_status ON public.alerts USING btree (status);


--
-- Name: ix_alerts_traffic_analysis_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_traffic_analysis_id ON public.alerts USING btree (traffic_analysis_id);


--
-- Name: ix_alerts_vulnerability_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_alerts_vulnerability_id ON public.alerts USING btree (vulnerability_id);


--
-- Name: ix_api_keys_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_api_keys_id ON public.api_keys USING btree (id);


--
-- Name: ix_api_keys_key; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_api_keys_key ON public.api_keys USING btree (key);


--
-- Name: ix_classification_reviews_created_at; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_created_at ON public.classification_reviews USING btree (created_at);


--
-- Name: ix_classification_reviews_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_device_id ON public.classification_reviews USING btree (device_id);


--
-- Name: ix_classification_reviews_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_id ON public.classification_reviews USING btree (id);


--
-- Name: ix_classification_reviews_reason; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_reason ON public.classification_reviews USING btree (reason);


--
-- Name: ix_classification_reviews_reviewed; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_reviewed ON public.classification_reviews USING btree (reviewed);


--
-- Name: ix_classification_reviews_traffic_analysis_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_classification_reviews_traffic_analysis_id ON public.classification_reviews USING btree (traffic_analysis_id);


--
-- Name: ix_device_vulnerabilities_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_device_vulnerabilities_device_id ON public.device_vulnerabilities USING btree (device_id);


--
-- Name: ix_device_vulnerabilities_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_device_vulnerabilities_id ON public.device_vulnerabilities USING btree (id);


--
-- Name: ix_device_vulnerabilities_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_device_vulnerabilities_status ON public.device_vulnerabilities USING btree (status);


--
-- Name: ix_device_vulnerabilities_vulnerability_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_device_vulnerabilities_vulnerability_id ON public.device_vulnerabilities USING btree (vulnerability_id);


--
-- Name: ix_devices_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_devices_id ON public.devices USING btree (id);


--
-- Name: ix_devices_ip_address; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_devices_ip_address ON public.devices USING btree (ip_address);


--
-- Name: ix_devices_mac_address; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_devices_mac_address ON public.devices USING btree (mac_address);


--
-- Name: ix_devices_manufacturer; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_devices_manufacturer ON public.devices USING btree (manufacturer);


--
-- Name: ix_devices_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_devices_status ON public.devices USING btree (status);


--
-- Name: ix_notifications_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_notifications_id ON public.notifications USING btree (id);


--
-- Name: ix_recommendations_alert_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_alert_id ON public.recommendations USING btree (alert_id);


--
-- Name: ix_recommendations_applied; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_applied ON public.recommendations USING btree (applied);


--
-- Name: ix_recommendations_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_device_id ON public.recommendations USING btree (device_id);


--
-- Name: ix_recommendations_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_id ON public.recommendations USING btree (id);


--
-- Name: ix_recommendations_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_status ON public.recommendations USING btree (status);


--
-- Name: ix_recommendations_vulnerability_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_recommendations_vulnerability_id ON public.recommendations USING btree (vulnerability_id);


--
-- Name: ix_security_events_alert_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_alert_id ON public.security_events USING btree (alert_id);


--
-- Name: ix_security_events_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_device_id ON public.security_events USING btree (device_id);


--
-- Name: ix_security_events_event_type; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_event_type ON public.security_events USING btree (event_type);


--
-- Name: ix_security_events_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_id ON public.security_events USING btree (id);


--
-- Name: ix_security_events_severity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_severity ON public.security_events USING btree (severity);


--
-- Name: ix_security_events_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_security_events_timestamp ON public.security_events USING btree ("timestamp");


--
-- Name: ix_traffic_analysis_classification; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_classification ON public.traffic_analysis USING btree (classification);


--
-- Name: ix_traffic_analysis_destination_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_destination_ip ON public.traffic_analysis USING btree (destination_ip);


--
-- Name: ix_traffic_analysis_device_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_device_id ON public.traffic_analysis USING btree (device_id);


--
-- Name: ix_traffic_analysis_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_id ON public.traffic_analysis USING btree (id);


--
-- Name: ix_traffic_analysis_is_anomaly; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_is_anomaly ON public.traffic_analysis USING btree (is_anomaly);


--
-- Name: ix_traffic_analysis_source_ip; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_source_ip ON public.traffic_analysis USING btree (source_ip);


--
-- Name: ix_traffic_analysis_timestamp; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_traffic_analysis_timestamp ON public.traffic_analysis USING btree ("timestamp");


--
-- Name: ix_vulnerabilities_cve_id; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX ix_vulnerabilities_cve_id ON public.vulnerabilities USING btree (cve_id);


--
-- Name: ix_vulnerabilities_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_vulnerabilities_id ON public.vulnerabilities USING btree (id);


--
-- Name: ix_vulnerabilities_last_modified_date; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_vulnerabilities_last_modified_date ON public.vulnerabilities USING btree (last_modified_date);


--
-- Name: ix_vulnerabilities_severity; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_vulnerabilities_severity ON public.vulnerabilities USING btree (severity);


--
-- Name: ix_webhooks_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_webhooks_id ON public.webhooks USING btree (id);


--
-- Name: alerts alerts_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- Name: alerts alerts_traffic_analysis_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_traffic_analysis_id_fkey FOREIGN KEY (traffic_analysis_id) REFERENCES public.traffic_analysis(id) ON DELETE SET NULL;


--
-- Name: alerts alerts_vulnerability_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.alerts
    ADD CONSTRAINT alerts_vulnerability_id_fkey FOREIGN KEY (vulnerability_id) REFERENCES public.vulnerabilities(id) ON DELETE SET NULL;


--
-- Name: classification_reviews classification_reviews_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.classification_reviews
    ADD CONSTRAINT classification_reviews_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- Name: classification_reviews classification_reviews_traffic_analysis_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.classification_reviews
    ADD CONSTRAINT classification_reviews_traffic_analysis_id_fkey FOREIGN KEY (traffic_analysis_id) REFERENCES public.traffic_analysis(id) ON DELETE SET NULL;


--
-- Name: device_vulnerabilities device_vulnerabilities_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_vulnerabilities
    ADD CONSTRAINT device_vulnerabilities_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE CASCADE;


--
-- Name: device_vulnerabilities device_vulnerabilities_vulnerability_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.device_vulnerabilities
    ADD CONSTRAINT device_vulnerabilities_vulnerability_id_fkey FOREIGN KEY (vulnerability_id) REFERENCES public.vulnerabilities(id) ON DELETE CASCADE;


--
-- Name: notifications notifications_alert_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.notifications
    ADD CONSTRAINT notifications_alert_id_fkey FOREIGN KEY (alert_id) REFERENCES public.alerts(id);


--
-- Name: recommendations recommendations_alert_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recommendations
    ADD CONSTRAINT recommendations_alert_id_fkey FOREIGN KEY (alert_id) REFERENCES public.alerts(id) ON DELETE CASCADE;


--
-- Name: recommendations recommendations_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recommendations
    ADD CONSTRAINT recommendations_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- Name: recommendations recommendations_vulnerability_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.recommendations
    ADD CONSTRAINT recommendations_vulnerability_id_fkey FOREIGN KEY (vulnerability_id) REFERENCES public.vulnerabilities(id) ON DELETE SET NULL;


--
-- Name: security_events security_events_alert_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_alert_id_fkey FOREIGN KEY (alert_id) REFERENCES public.alerts(id) ON DELETE SET NULL;


--
-- Name: security_events security_events_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.security_events
    ADD CONSTRAINT security_events_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- Name: traffic_analysis traffic_analysis_device_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.traffic_analysis
    ADD CONSTRAINT traffic_analysis_device_id_fkey FOREIGN KEY (device_id) REFERENCES public.devices(id) ON DELETE SET NULL;


--
-- PostgreSQL database dump complete
--

\unrestrict Dx98p15yTIejLnGo9T0YpZ8vG568wRqlihlIU27QhsQIbYo7qSSaqjeneROf1ie

