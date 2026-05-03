--
-- PostgreSQL database dump
--

\restrict pITBGvfyQfr34OvaoI2KtyWw9Wpe5EjJCUyXxeKa2UEdkxOFvnHhWY7uorcKx1h

-- Dumped from database version 16.13 (Ubuntu 16.13-0ubuntu0.24.04.1)
-- Dumped by pg_dump version 16.13 (Ubuntu 16.13-0ubuntu0.24.04.1)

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
-- Name: fn_авто_дата(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."fn_авто_дата"() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    NEW.Дата_изменения := CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$;


ALTER FUNCTION public."fn_авто_дата"() OWNER TO postgres;

--
-- Name: fn_аудит(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."fn_аудит"() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    INSERT INTO "Журнал_аудита" (id_Записи, id_Инцидента, Тип, Старое, Новое, Инициатор, Время)
    VALUES (
        (SELECT COALESCE(MAX(id_Записи), 0) + 1 FROM "Журнал_аудита"),
        COALESCE(NEW.id_Инцидента, OLD.id_Инцидента),
        TG_OP,
        CASE WHEN TG_OP = 'DELETE' THEN row_to_json(OLD)::TEXT ELSE NULL END,
        CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE row_to_json(NEW)::TEXT END,
        CURRENT_USER,
        CURRENT_TIMESTAMP
    );
    RETURN NULL;
END;
$$;


ALTER FUNCTION public."fn_аудит"() OWNER TO postgres;

--
-- Name: fn_запрет_удаления(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."fn_запрет_удаления"() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    v_status VARCHAR(20);
BEGIN
    SELECT Наименование INTO v_status FROM "Справочник_статусов" WHERE id_Статуса = OLD.id_Статуса;
    IF v_status IS NULL OR v_status <> 'Закрыт' THEN
        RAISE EXCEPTION 'Удаление запрещено. Инцидент имеет статус: %', v_status;
    END IF;
    RETURN OLD;
END;
$$;


ALTER FUNCTION public."fn_запрет_удаления"() OWNER TO postgres;

--
-- Name: fn_контроль_уязвимости(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."fn_контроль_уязвимости"() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.id_Уязвимости IS NOT NULL THEN
        UPDATE "Уязвимости" SET Статус = 'Повторно открыта' 
        WHERE id_Уязвимости = NEW.id_Уязвимости AND Статус = 'Исправлена';
    END IF;
    RETURN NEW;
END;
$$;


ALTER FUNCTION public."fn_контроль_уязвимости"() OWNER TO postgres;

--
-- Name: fn_проверка_степени(); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."fn_проверка_степени"() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.Степень IS NULL OR NEW.Степень < 1 OR NEW.Степень > 5 THEN
        RAISE EXCEPTION 'Степень угрозы должна быть от 1 до 5';
    END IF;
    RETURN NEW;
END;
$$;


ALTER FUNCTION public."fn_проверка_степени"() OWNER TO postgres;

--
-- Name: Количество_инцидентов_за_период(timestamp without time zone, timestamp without time zone); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."Количество_инцидентов_за_период"(p_start timestamp without time zone, p_end timestamp without time zone) RETURNS bigint
    LANGUAGE sql
    AS $$
    SELECT COUNT(*)
    FROM "Инциденты"
    WHERE "Дата_обнаружения" >= p_start
      AND "Дата_обнаружения" <= p_end;
$$;


ALTER FUNCTION public."Количество_инцидентов_за_период"(p_start timestamp without time zone, p_end timestamp without time zone) OWNER TO postgres;

--
-- Name: Проверка_уровня_угрозы(integer); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."Проверка_уровня_угрозы"("p_id_инцидента" integer) RETURNS boolean
    LANGUAGE sql
    AS $$
    SELECT "Степень" BETWEEN 1 AND 5
    FROM "Инциденты"
    WHERE "id_Инцидента" = p_id_инцидента;
$$;


ALTER FUNCTION public."Проверка_уровня_угрозы"("p_id_инцидента" integer) OWNER TO postgres;

--
-- Name: Среднее_время_реагирования(integer); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."Среднее_время_реагирования"("p_id_сотрудника" integer) RETURNS interval
    LANGUAGE sql
    AS $$
    SELECT AVG("Дата_закрытия" - "Дата_обнаружения")
    FROM "Инциденты"
    WHERE "id_Ответственного" = p_id_сотрудника
      AND "Дата_закрытия" IS NOT NULL;
$$;


ALTER FUNCTION public."Среднее_время_реагирования"("p_id_сотрудника" integer) OWNER TO postgres;

--
-- Name: Частые_уязвимости_за_квартал(integer, integer); Type: FUNCTION; Schema: public; Owner: postgres
--

CREATE FUNCTION public."Частые_уязвимости_за_квартал"(p_year integer, p_quarter integer) RETURNS TABLE("id_Уязвимости" integer, cve character varying, "Число_инцидентов" bigint)
    LANGUAGE sql
    AS $$
    SELECT у."id_Уязвимости", у."cve", COUNT(и."id_Инцидента")
    FROM "Уязвимости" у
    JOIN "Инциденты" и ON у."id_Уязвимости" = и."id_Уязвимости"
    WHERE EXTRACT(YEAR FROM и."Дата_обнаружения") = p_year
      AND EXTRACT(QUARTER FROM и."Дата_обнаружения") = p_quarter
    GROUP BY у."id_Уязвимости", у."cve"
    ORDER BY COUNT(и."id_Инцидента") DESC;
$$;


ALTER FUNCTION public."Частые_уязвимости_за_квартал"(p_year integer, p_quarter integer) OWNER TO postgres;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: Журнал_аудита; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Журнал_аудита" (
    "id_Записи" integer NOT NULL,
    "id_Инцидента" integer NOT NULL,
    "Тип" character varying(10) NOT NULL,
    "Старое" text,
    "Новое" text,
    "Инициатор" character varying(50) NOT NULL,
    "Время" timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


ALTER TABLE public."Журнал_аудита" OWNER TO postgres;

--
-- Name: Журнал_мер; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Журнал_мер" (
    "id_Меры" integer NOT NULL,
    "id_Инцидента" integer NOT NULL,
    "id_Исполнителя" integer NOT NULL,
    "Действие" character varying(100) NOT NULL,
    "Дата_выполнения" timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL
);


ALTER TABLE public."Журнал_мер" OWNER TO postgres;

--
-- Name: Инциденты; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Инциденты" (
    "id_Инцидента" integer NOT NULL,
    "id_Оборудования" integer NOT NULL,
    "id_Уязвимости" integer,
    "id_Ответственного" integer,
    "id_Статуса" integer NOT NULL,
    "Степень" integer NOT NULL,
    "Дата_обнаружения" timestamp without time zone DEFAULT CURRENT_TIMESTAMP NOT NULL,
    "Дата_закрытия" timestamp without time zone,
    "Дата_изменения" timestamp without time zone DEFAULT CURRENT_TIMESTAMP,
    "Описание" text NOT NULL,
    CONSTRAINT "Инциденты_Степень_check" CHECK ((("Степень" >= 1) AND ("Степень" <= 5)))
);


ALTER TABLE public."Инциденты" OWNER TO postgres;

--
-- Name: Оборудование; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Оборудование" (
    "id_Оборудования" integer NOT NULL,
    "Наименование" character varying(100) NOT NULL,
    "Тип" character varying(50),
    "Серийный_номер" character varying(50) NOT NULL,
    "Статус" character varying(20) NOT NULL,
    "id_Объекта" integer NOT NULL
);


ALTER TABLE public."Оборудование" OWNER TO postgres;

--
-- Name: Сотрудники; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Сотрудники" (
    "id_Сотрудника" integer NOT NULL,
    "Фамилия" character varying(50) NOT NULL,
    "Имя" character varying(50) NOT NULL,
    "Должность" character varying(80) NOT NULL,
    "Телефон" character varying(20),
    "Допуск" character varying(30) NOT NULL
);


ALTER TABLE public."Сотрудники" OWNER TO postgres;

--
-- Name: Справочник_статусов; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Справочник_статусов" (
    "id_Статуса" integer NOT NULL,
    "Наименование" character varying(20) NOT NULL,
    "Описание" text
);


ALTER TABLE public."Справочник_статусов" OWNER TO postgres;

--
-- Name: Уязвимости; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Уязвимости" (
    "id_Уязвимости" integer NOT NULL,
    cve character varying(20) NOT NULL,
    "Оценка" numeric(3,1) NOT NULL,
    "Статус" character varying(20) NOT NULL,
    CONSTRAINT "Уязвимости_Оценка_check" CHECK ((("Оценка" >= 0.0) AND ("Оценка" <= 10.0)))
);


ALTER TABLE public."Уязвимости" OWNER TO postgres;

--
-- Name: Энергообъекты; Type: TABLE; Schema: public; Owner: postgres
--

CREATE TABLE public."Энергообъекты" (
    "id_Объекта" integer NOT NULL,
    "Наименование" character varying(100) NOT NULL,
    "Город" character varying(50) NOT NULL,
    "Улица" character varying(100) NOT NULL,
    "Дом" character varying(20) NOT NULL,
    "Категория" integer NOT NULL,
    CONSTRAINT "Энергообъекты_Категория_check" CHECK ((("Категория" >= 1) AND ("Категория" <= 5)))
);


ALTER TABLE public."Энергообъекты" OWNER TO postgres;

--
-- Data for Name: Журнал_аудита; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Журнал_аудита" ("id_Записи", "id_Инцидента", "Тип", "Старое", "Новое", "Инициатор", "Время") FROM stdin;
1	99	INSERT	\N	\N	postgres	2026-05-04 02:23:45.616265
2	1	UPDATE	\N	{"id_Инцидента":1,"id_Оборудования":1,"id_Уязвимости":1,"id_Ответственного":1,"id_Статуса":3,"Степень":5,"Дата_обнаружения":"2025-03-10T08:00:00","Дата_закрытия":"2025-03-10T12:30:00","Дата_изменения":"2026-05-04T02:54:39.497531","Описание":"Обновление для теста"}	postgres	2026-05-04 02:54:39.497531
3	100	INSERT	\N	\N	postgres	2026-05-04 02:59:32.275477
4	101	INSERT	\N	\N	postgres	2026-05-04 03:08:41.846063
\.


--
-- Data for Name: Журнал_мер; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Журнал_мер" ("id_Меры", "id_Инцидента", "id_Исполнителя", "Действие", "Дата_выполнения") FROM stdin;
1	1	1	Изоляция контроллера от сети	2025-03-10 09:00:00
2	1	1	Смена учетных данных	2025-03-10 11:00:00
3	2	1	Блокировка IP-адреса атакующего	2025-03-15 11:00:00
4	4	2	Перезагрузка и обновление прошивки датчика	2025-04-20 14:30:00
\.


--
-- Data for Name: Инциденты; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Инциденты" ("id_Инцидента", "id_Оборудования", "id_Уязвимости", "id_Ответственного", "id_Статуса", "Степень", "Дата_обнаружения", "Дата_закрытия", "Дата_изменения", "Описание") FROM stdin;
2	2	2	1	2	4	2025-03-15 10:00:00	\N	2026-05-04 00:08:24.407968	Попытка эксплуатации известной уязвимости на сервере
3	1	1	2	2	5	2025-04-01 09:00:00	\N	2026-05-04 00:08:24.407968	Повторная фиксация атаки на тот же контроллер
4	3	3	2	3	3	2025-04-20 14:00:00	2025-04-20 15:00:00	2026-05-04 00:08:24.407968	Отказ датчика из-за программной ошибки
99	1	1	1	1	3	2026-05-04 02:23:45.616265	\N	2026-05-04 02:23:45.616265	Тест аудита
1	1	1	1	3	5	2025-03-10 08:00:00	2025-03-10 12:30:00	2026-05-04 02:54:39.497531	Обновление для теста
100	2	2	1	1	4	2026-05-04 02:59:32.275477	\N	2026-05-04 02:59:32.275477	Повторная атака
101	2	2	1	1	4	2026-05-04 03:08:41.846063	\N	2026-05-04 03:08:41.846063	Повторная атака
\.


--
-- Data for Name: Оборудование; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Оборудование" ("id_Оборудования", "Наименование", "Тип", "Серийный_номер", "Статус", "id_Объекта") FROM stdin;
1	Контроллер РЗА Siemens	Защита	SN-RZA-001	Работает	1
2	Сервер АСУ ТП	Сервер	SN-SRV-002	Работает	1
3	Датчик вибрации турбины	Датчик	SN-SEN-003	Ремонт	2
\.


--
-- Data for Name: Сотрудники; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Сотрудники" ("id_Сотрудника", "Фамилия", "Имя", "Должность", "Телефон", "Допуск") FROM stdin;
1	Иванов	Иван	Инженер АСУ ТП	+79001112233	АСУ ТП
2	Петров	Сергей	Специалист ИБ	+79004445566	Ограниченный
\.


--
-- Data for Name: Справочник_статусов; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Справочник_статусов" ("id_Статуса", "Наименование", "Описание") FROM stdin;
1	Новый	\N
2	В работе	\N
3	Закрыт	\N
\.


--
-- Data for Name: Уязвимости; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Уязвимости" ("id_Уязвимости", cve, "Оценка", "Статус") FROM stdin;
1	CVE-2024-1001	8.5	Открыта
3	CVE-2024-1003	6.0	Открыта
2	CVE-2024-1002	9.1	Повторно открыта
\.


--
-- Data for Name: Энергообъекты; Type: TABLE DATA; Schema: public; Owner: postgres
--

COPY public."Энергообъекты" ("id_Объекта", "Наименование", "Город", "Улица", "Дом", "Категория") FROM stdin;
1	Подстанция 110/10кВ "Северная"	Москва	ул. Промышленная	15	5
2	ТЭЦ-12 "Восточная"	Санкт-Петербург	пр. Энергетиков	8	4
\.


--
-- Name: Журнал_аудита Журнал_аудита_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Журнал_аудита"
    ADD CONSTRAINT "Журнал_аудита_pkey" PRIMARY KEY ("id_Записи");


--
-- Name: Журнал_мер Журнал_мер_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Журнал_мер"
    ADD CONSTRAINT "Журнал_мер_pkey" PRIMARY KEY ("id_Меры");


--
-- Name: Инциденты Инциденты_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Инциденты"
    ADD CONSTRAINT "Инциденты_pkey" PRIMARY KEY ("id_Инцидента");


--
-- Name: Оборудование Оборудование_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Оборудование"
    ADD CONSTRAINT "Оборудование_pkey" PRIMARY KEY ("id_Оборудования");


--
-- Name: Оборудование Оборудование_Серийный_номер_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Оборудование"
    ADD CONSTRAINT "Оборудование_Серийный_номер_key" UNIQUE ("Серийный_номер");


--
-- Name: Сотрудники Сотрудники_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Сотрудники"
    ADD CONSTRAINT "Сотрудники_pkey" PRIMARY KEY ("id_Сотрудника");


--
-- Name: Справочник_статусов Справочник_статусов_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Справочник_статусов"
    ADD CONSTRAINT "Справочник_статусов_pkey" PRIMARY KEY ("id_Статуса");


--
-- Name: Уязвимости Уязвимости_cve_key; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Уязвимости"
    ADD CONSTRAINT "Уязвимости_cve_key" UNIQUE (cve);


--
-- Name: Уязвимости Уязвимости_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Уязвимости"
    ADD CONSTRAINT "Уязвимости_pkey" PRIMARY KEY ("id_Уязвимости");


--
-- Name: Энергообъекты Энергообъекты_pkey; Type: CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Энергообъекты"
    ADD CONSTRAINT "Энергообъекты_pkey" PRIMARY KEY ("id_Объекта");


--
-- Name: Инциденты tr_авто_дата; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER "tr_авто_дата" BEFORE UPDATE ON public."Инциденты" FOR EACH ROW EXECUTE FUNCTION public."fn_авто_дата"();


--
-- Name: Инциденты tr_аудит; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER "tr_аудит" AFTER INSERT OR DELETE OR UPDATE ON public."Инциденты" FOR EACH ROW EXECUTE FUNCTION public."fn_аудит"();


--
-- Name: Инциденты tr_запрет_удаления; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER "tr_запрет_удаления" BEFORE DELETE ON public."Инциденты" FOR EACH ROW EXECUTE FUNCTION public."fn_запрет_удаления"();


--
-- Name: Инциденты tr_контроль_уязвимости; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER "tr_контроль_уязвимости" BEFORE INSERT OR UPDATE ON public."Инциденты" FOR EACH ROW EXECUTE FUNCTION public."fn_контроль_уязвимости"();


--
-- Name: Инциденты tr_проверка_степени; Type: TRIGGER; Schema: public; Owner: postgres
--

CREATE TRIGGER "tr_проверка_степени" BEFORE INSERT OR UPDATE ON public."Инциденты" FOR EACH ROW EXECUTE FUNCTION public."fn_проверка_степени"();


--
-- Name: Журнал_аудита Журнал_аудита_id_Инцидента_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Журнал_аудита"
    ADD CONSTRAINT "Журнал_аудита_id_Инцидента_fkey" FOREIGN KEY ("id_Инцидента") REFERENCES public."Инциденты"("id_Инцидента");


--
-- Name: Журнал_мер Журнал_мер_id_Инцидента_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Журнал_мер"
    ADD CONSTRAINT "Журнал_мер_id_Инцидента_fkey" FOREIGN KEY ("id_Инцидента") REFERENCES public."Инциденты"("id_Инцидента");


--
-- Name: Журнал_мер Журнал_мер_id_Исполнителя_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Журнал_мер"
    ADD CONSTRAINT "Журнал_мер_id_Исполнителя_fkey" FOREIGN KEY ("id_Исполнителя") REFERENCES public."Сотрудники"("id_Сотрудника");


--
-- Name: Инциденты Инциденты_id_Оборудования_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Инциденты"
    ADD CONSTRAINT "Инциденты_id_Оборудования_fkey" FOREIGN KEY ("id_Оборудования") REFERENCES public."Оборудование"("id_Оборудования");


--
-- Name: Инциденты Инциденты_id_Ответственного_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Инциденты"
    ADD CONSTRAINT "Инциденты_id_Ответственного_fkey" FOREIGN KEY ("id_Ответственного") REFERENCES public."Сотрудники"("id_Сотрудника");


--
-- Name: Инциденты Инциденты_id_Статуса_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Инциденты"
    ADD CONSTRAINT "Инциденты_id_Статуса_fkey" FOREIGN KEY ("id_Статуса") REFERENCES public."Справочник_статусов"("id_Статуса");


--
-- Name: Инциденты Инциденты_id_Уязвимости_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Инциденты"
    ADD CONSTRAINT "Инциденты_id_Уязвимости_fkey" FOREIGN KEY ("id_Уязвимости") REFERENCES public."Уязвимости"("id_Уязвимости");


--
-- Name: Оборудование Оборудование_id_Объекта_fkey; Type: FK CONSTRAINT; Schema: public; Owner: postgres
--

ALTER TABLE ONLY public."Оборудование"
    ADD CONSTRAINT "Оборудование_id_Объекта_fkey" FOREIGN KEY ("id_Объекта") REFERENCES public."Энергообъекты"("id_Объекта");


--
-- PostgreSQL database dump complete
--

\unrestrict pITBGvfyQfr34OvaoI2KtyWw9Wpe5EjJCUyXxeKa2UEdkxOFvnHhWY7uorcKx1h

