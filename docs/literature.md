# Научные источники

Подборка к главе 1 плана ВКР: статьи, книги и стандарты по разделам, к каждому источнику
пометка, для чего он в работе. Стандарты и документация, которые уже есть в плане (OASIS MQTT 5.0,
NIST SP 800-207 и 800-162, RFC 5280 и 8446, SPIFFE, спецификации TCG), здесь не повторяются.
Сравнение с промышленными аналогами в [analogs.md](analogs.md) и [comparison-aws.md](comparison-aws.md).

**Как проверено.** Авторы, название, журнал, год, том, номер и страницы каждой записи с DOI
взяты из реестра Crossref 18 декабря 2026 года, а источников 32–34 27 декабря, а не по памяти. Источники 37 и 38
сверены 27 декабря по страницам издателей. Статья Д. И. Дикого и ГОСТ Р
сверены по их первоисточникам. Где поле проверить не удалось, это помечено «уточнить».

**Оформление.** По ГОСТ Р 7.0.100-2018, иностранные источники на языке оригинала. У одного, двух
и трёх авторов запись начинается с фамилии первого. У четырёх и более запись начинается с
названия: четыре автора перечислены все, при пяти и более первые три и «[et al.]». Порядок в итоговом списке (по алфавиту или по порядку ссылок),
форму «Текст : электронный» и нужна ли дата обращения, сверить с методическими указаниями кафедры.

## 1.1 MQTT и его защита

1. Dinculeană, D. Vulnerabilities and Limitations of MQTT Protocol Used between IoT Devices /
   D. Dinculeană, X. Cheng. – Текст : электронный // Applied Sciences. – 2019. – Vol. 9, No. 5. –
   Art. 848. – DOI 10.3390/app9050848.
   *Для работы:* слабые места MQTT и почему встроенной защиты протокола мало (1.1).
2. Andy, S. Attack scenarios and security analysis of MQTT communication protocol in IoT system /
   S. Andy, B. Rahardjo, B. Hanindhito. – Текст : электронный // 2017 4th International Conference
   on Electrical Engineering, Computer Science and Informatics (EECSI). – [S. l.] : IEEE, 2017. –
   P. 1–6. – DOI 10.1109/EECSI.2017.8239179.
   *Для работы:* сценарии атак на MQTT, к модели угроз (2.1).
3. Дикий, Д. И. Анализ протокола MQTT на атаки «отказ в обслуживании» / Д. И. Дикий. – Текст :
   электронный // Научно-технический вестник информационных технологий, механики и оптики. –
   2020. – Т. 20, № 2. – С. 223–232. – DOI 10.17586/2226-1494-2020-20-2-223-232.
   *Для работы:* русскоязычный источник об отказе в обслуживании через MQTT, к флуду в модели
   угроз (2.1) и эксперименту с атаками (4.3).

## 1.2 Zero Trust

4. Zero Trust Architecture (ZTA): A Comprehensive Survey / N. F. Syed, S. W. Shah, A. Shaghaghi
   [et al.]. – Текст : электронный // IEEE Access. – 2022. – Vol. 10. – P. 57143–57179. –
   DOI 10.1109/ACCESS.2022.3174679.
   *Для работы:* обзор принципов и составных частей Zero Trust, дополняет NIST SP 800-207 (1.2).
5. Theory and Application of Zero Trust Security: A Brief Survey / H. Kang, G. Liu, Q. Wang
   [et al.]. – Текст : электронный // Entropy. – 2023. – Vol. 25, No. 12. – Art. 1595. –
   DOI 10.3390/e25121595.
   *Для работы:* что такое доверие в Zero Trust и как его определяют, к понятию trust score (1.2, 1.5).
6. Dissecting zero trust: research landscape and its implementation in IoT / C. Liu, R. Tan, Y. Wu
   [et al.]. – Текст : электронный // Cybersecurity. – 2024. – Vol. 7, No. 1. – Art. 20. –
   DOI 10.1186/s42400-024-00212-0.
   *Для работы:* состояние исследований Zero Trust в IoT и открытые задачи, к актуальности (введение, 1.2).
7. Li, S. Future Industry Internet of Things with Zero-trust Security / S. Li, M. Iqbal, N. Saxena. –
   Текст : электронный // Information Systems Frontiers. – 2024. – Vol. 26, No. 5. – P. 1653–1666. –
   DOI 10.1007/s10796-021-10199-5.
   *Для работы:* Zero Trust в промышленном IoT (1.2). Статья вышла в сети в 2022 году, в номере в 2024.

## 1.3 PKI, отзыв сертификатов и TPM

8. An End-to-End Measurement of Certificate Revocation in the Web's PKI / Y. Liu, W. Tome, L. Zhang
   [et al.]. – Текст : электронный // Proceedings of the 2015 Internet Measurement Conference. –
   [S. l.] : ACM, 2015. – P. 183–196. – DOI 10.1145/2815675.2815685.
   *Для работы:* замер того, как на деле работает отзыв сертификатов, к тезису «отзыв работает
   плохо, нужны короткие сертификаты» (1.3).
9. PKI4IoT: Towards public key infrastructure for the Internet of Things / J. Höglund,
   S. Lindemer, M. Furuhed, S. Raza. – Текст : электронный // Computers & Security. – 2020. –
   Vol. 89. – Art. 101658. – DOI 10.1016/j.cose.2019.101658.
   *Для работы:* PKI для устройств с ограниченными ресурсами (1.3, 3.1).
10. Arthur, W. A Practical Guide to TPM 2.0 : Using the New Trusted Platform Module in the New Age
    of Security / W. Arthur, D. Challener, K. Goldman. – Berkeley : Apress, 2015. –
    DOI 10.1007/978-1-4302-6584-9.
    *Для работы:* устройство TPM 2.0, ключи EK и AK, иерархии ключей и активация учётных данных,
    к 1.3 и 3.6. Книга в открытом доступе.

## 1.4 Модели доступа

11. Role-based access control models / R. S. Sandhu, E. J. Coyne, H. L. Feinstein, C. E. Youman. –
    Текст : электронный // Computer. – 1996. – Vol. 29, No. 2. – P. 38–47. – DOI 10.1109/2.485845.
    *Для работы:* классическое описание RBAC (1.4).
12. Attribute-Based Access Control / V. C. Hu, D. R. Kuhn, D. F. Ferraiolo, J. Voas. – Текст :
    электронный // Computer. – 2015. – Vol. 48, No. 2. – P. 85–88. – DOI 10.1109/MC.2015.33.
    *Для работы:* короткое изложение ABAC от авторов NIST SP 800-162 (1.4).
13. Park, J. The UCON_ABC usage control model / J. Park, R. Sandhu. – Текст : электронный // ACM
    Transactions on Information and System Security. – 2004. – Vol. 7, No. 1. – P. 128–174. –
    DOI 10.1145/984334.984339.
    *Для работы:* теоретическая основа непрерывной авторизации: решение пересматривается, пока
    длится доступ, а атрибуты субъекта меняются по ходу. Это ближайшая формальная модель к
    тому, что делает ZTMQ (1.4, 1.6).
14. Access control in the Internet of Things: Big challenges and new opportunities / A. Ouaddah, H. Mousannif, A. Abou Elkalam, A. Ait Ouahman. – Текст : электронный // Computer
    Networks. – 2017. – Vol. 112. – P. 237–262. – DOI 10.1016/j.comnet.2016.11.007.
    *Для работы:* обзор моделей управления доступом в IoT и их ограничений (1.4, 1.7).
15. ГОСТ Р 59383–2021. Информационные технологии. Методы и средства обеспечения безопасности.
    Основы управления доступом : национальный стандарт Российской Федерации : утверждён и введён
    в действие Приказом Федерального агентства по техническому регулированию и метрологии от
    20 мая 2021 г. № 414-ст : дата введения 2021-11-30. – Текст : непосредственный.
    *Для работы:* российская терминология управления доступом (1.4). Издателя и объём уточнить
    по изданию.

## 1.5 Оценка доверия и обнаружение аномалий

16. Yan, Z. A survey on trust management for Internet of Things / Z. Yan, P. Zhang, A. V. Vasilakos. –
    Текст : электронный // Journal of Network and Computer Applications. – 2014. – Vol. 42. –
    P. 120–134. – DOI 10.1016/j.jnca.2014.01.014.
    *Для работы:* классический обзор управления доверием в IoT, свойства и цели trust management (1.5).
17. Guo, J. A survey of trust computation models for service management in internet of things
    systems / J. Guo, I.-R. Chen, J. J. P. Tsai. – Текст : электронный // Computer Communications. –
    2017. – Vol. 97. – P. 1–14. – DOI 10.1016/j.comcom.2016.10.012.
    *Для работы:* как вычисляют доверие: прямые наблюдения, рекомендации, обновление и старение
    оценки. К модели доверия (1.5, 2.3).
18. Towards trustworthy Internet of Things: A survey on Trust Management applications and
    schemes / A. Sharma, E. S. Pilli, A. P. Mazumdar, P. Gera. – Текст : электронный // Computer
    Communications. – 2020. – Vol. 160. – P. 475–493. – DOI 10.1016/j.comcom.2020.06.030.
    *Для работы:* более свежий обзор схем доверия в IoT (1.5).
19. A fuzzy approach to trust based access control in internet of things / P. N. Mahalle, P. A. Thakre, N. R. Prasad, R. Prasad. – Текст : электронный // Wireless VITAE
    2013. – [S. l.] : IEEE, 2013. – P. 1–5. – DOI 10.1109/VITAE.2013.6617083.
    *Для работы:* ранний пример управления доступом в IoT по оценке доверия (1.5, 1.6).
20. Trust Management in Decentralized IoT Access Control System / G. D. Putra,
    V. Dedeoglu, S. S. Kanhere, R. Jurdak. – Текст : электронный // 2020 IEEE International
    Conference on Blockchain and Cryptocurrency (ICBC). – [S. l.] : IEEE, 2020. – P. 1–9. –
    DOI 10.1109/ICBC48266.2020.9169481.
    *Для работы:* доверие и репутация как атрибуты в политике ABAC, на блокчейне (1.6).
21. Ma, Y.-W. A novel risk-based access control engine in zero trust architecture for IoT network /
    Y.-W. Ma, P.-H. Chiu. – Текст : электронный // International Journal of Information Security. –
    2025. – Vol. 24, No. 3. – Art. 124. – DOI 10.1007/s10207-025-01030-2.
    *Для работы:* свежая работа о решении по риску каждого взаимодействия в Zero Trust для IoT,
    близка к ZTMQ по замыслу, сравнить в 1.6.
22. Chatterjee, A. IoT anomaly detection methods and applications: A survey / A. Chatterjee,
    B. S. Ahmed. – Текст : электронный // Internet of Things. – 2022. – Vol. 19. – Art. 100568. –
    DOI 10.1016/j.iot.2022.100568.
    *Для работы:* обзор методов обнаружения аномалий в IoT (1.5).
23. Kitsune: An Ensemble of Autoencoders for Online Network Intrusion Detection / Y. Mirsky,
    T. Doitshman, Y. Elovici, A. Shabtai. – Текст : электронный // Proceedings 2018 Network and
    Distributed System Security Symposium. – [S. l.] : Internet Society, 2018. –
    DOI 10.14722/ndss.2018.23204.
    *Для работы:* пример машинного обучения без учителя для обнаружения вторжений, для сравнения
    с правилами (1.5, решение 032).
24. N-BaIoT – Network-Based Detection of IoT Botnet Attacks Using Deep Autoencoders / Y. Meidan,
    M. Bohadana, Y. Mathov [et al.]. – Текст : электронный // IEEE Pervasive Computing. – 2018. –
    Vol. 17, No. 3. – P. 12–22. – DOI 10.1109/MPRV.2018.03367731.
    *Для работы:* поведенческое обнаружение ботнетов на IoT-устройствах, ещё один пример ML (1.5).
25. Sommer, R. Outside the Closed World: On Using Machine Learning for Network Intrusion Detection /
    R. Sommer, V. Paxson. – Текст : электронный // 2010 IEEE Symposium on Security and Privacy. –
    [S. l.] : IEEE, 2010. – P. 305–316. – DOI 10.1109/SP.2010.25.
    *Для работы:* почему машинное обучение в обнаружении вторжений работает хуже, чем в других
    задачах. Главная опора решения 032 (правила вместо ML) в 1.5.
26. Axelsson, S. The base-rate fallacy and the difficulty of intrusion detection / S. Axelsson. –
    Текст : электронный // ACM Transactions on Information and System Security. – 2000. – Vol. 3,
    No. 3. – P. 186–205. – DOI 10.1145/357830.357849.
    *Для работы:* почему даже малая доля ложных срабатываний делает систему бесполезной, когда атак
    мало. К цене ложных срабатываний (1.5, 4.4).

## 1.6 Непрерывная авторизация в публикации-подписке

27. Improving MQTT by Inclusion of Usage Control / A. La Marra, F. Martinelli, P. Mori [et al.]. – Текст : электронный // Security, Privacy, and Anonymity in Computation,
    Communication, and Storage : 10th International Conference, SpaCCS 2017. – Cham : Springer,
    2017. – P. 545–560. – (Lecture Notes in Computer Science). – DOI 10.1007/978-3-319-72389-1_43.
    *Для работы:* ближайшая научная работа: модель UCON в брокере MQTT, права подписчика
    пересматриваются по изменяемым атрибутам. Сравнить с ZTMQ в 1.6. Номер тома серии уточнить.
28. Introducing Usage Control in MQTT / A. La Marra, F. Martinelli, P. Mori [et al.]. – Текст :
    электронный // Computer Security : ESORICS 2017 International Workshops, CyberICPS 2017 and
    SECPRE 2017. – Cham : Springer, 2018. – P. 35–43. – (Lecture Notes in Computer Science). –
    DOI 10.1007/978-3-319-72817-9_3.
    *Для работы:* та же группа авторов, реализация на Raspberry Pi и оценка производительности.
    Номер тома серии уточнить.
29. AUPS: An Open Source AUthenticated Publish/Subscribe system for the Internet of Things /
    A. Rizzardi, S. Sicari, D. Miorandi, A. Coen-Porisini. – Текст : электронный //
    Information Systems. – 2016. – Vol. 62. – P. 29–41. – DOI 10.1016/j.is.2016.05.004.
    *Для работы:* открытая система аутентификации и авторизации поверх MQTT (1.6).
30. Neisse, R. Enforcement of security policy rules for the Internet of Things / R. Neisse,
    G. Steri, G. Baldini. – Текст : электронный // 2014 IEEE 10th International Conference on
    Wireless and Mobile Computing, Networking and Communications (WiMob). – [S. l.] : IEEE, 2014. –
    P. 165–172. – DOI 10.1109/WiMOB.2014.6962166.
    *Для работы:* применение правил политики безопасности в IoT, к разделению PDP и PEP (1.4, 1.6).
31. Sengul, C. Message Queuing Telemetry Transport (MQTT) and Transport Layer Security (TLS) Profile
    of Authentication and Authorization for Constrained Environments (ACE) Framework : RFC 9431 /
    C. Sengul, A. Kirby. – [S. l.] : IETF, 2023. – Текст : электронный. – DOI 10.17487/RFC9431.
    *Для работы:* стандарт IETF об авторизации в MQTT по токенам доступа, альтернатива нашему
    подходу на сертификатах (1.6).
32. Trust Aware Continuous Authorization for Zero Trust in Consumer Internet of Things / T. Dimitrakos,
    T. Dilshener, A. Kravtsov [et al.]. – Текст : электронный // 2020 IEEE 19th International Conference on
    Trust, Security and Privacy in Computing and Communications (TrustCom). – [S. l.] : IEEE, 2020. –
    P. 1801–1812. – DOI 10.1109/TrustCom50675.2020.00247.
    *Для работы:* доверие внутри правил ABAC и непрерывный пересмотр для умного дома. Среди авторов
    La Marra, Martinelli, Rizos и Saracino. Из-за этой работы уточнена новизна (решение 113), прочитать целиком.
33. BlueSky: Towards Convergence of Zero Trust Principles and Score-Based Authorization for IoT Enabled
    Smart Systems / S. Ameer, M. Gupta, S. Bhatt, R. Sandhu. – Текст : электронный // Proceedings of the
    27th ACM Symposium on Access Control Models and Technologies (SACMAT ’22). – New York : ACM, 2022. –
    P. 235–244. – DOI 10.1145/3532105.3535020.
    *Для работы:* требования к авторизации по оценке в системах Zero Trust для IoT, без реализации.
34. A Novel MQTT-ZT Secure Broker: Zero Trust Architecture for IoT Security / M. James, T. Newe,
    D. O’Shea, G. D. O’Mahony. – Текст : электронный // 2025 IEEE International Conference on Cyber
    Security and Resilience (CSR). – [S. l.] : IEEE, 2025. – P. 433–439. –
    DOI 10.1109/CSR64739.2025.11130016.
    *Для работы:* ABAC и точка применения решений внутри брокера MQTT.
35. Attribute-Based Zero Trust Authorization With Per-Message Policies for MQTT-Based Aircraft Cabin IoT /
    N. Kuse, G. de Carvalho Bertoli, N. Vyas [et al.]. – Текст : электронный // arXiv : [сайт]. – 2026. –
    arXiv:2612.22477. – Препринт.
    *Для работы:* ABAC для MQTT без изменения брокера, политика внутри сообщения.
36. TrustMQTT : [репозиторий исходного кода]. – 2026. – URL: https://github.com/richujames/trustmqtt
    (дата обращения: 27.12.2026). – Текст : электронный.
    *Для работы:* самый близкий проект: плагин для Mosquitto с нормой поведения и ступенчатым
    ограничением прав. Лицензия не указана, код не использовать.

## К введению

37. State of IoT 2026: 23.8 billion connected IoT devices / J.-A. Sava. – Текст : электронный // IoT Analytics :
    [сайт]. – 2026. – 9 дек. – URL: https://iot-analytics.com/number-connected-iot-devices/ (дата обращения:
    27.12.2026).
    *Для работы:* число IoT-устройств, к актуальности: 21,0 млрд в 2025 году, прогноз 37,9 млрд на 2030 год.
    Считаются активные соединения, без компьютеров и телефонов.
38. Understanding the Mirai Botnet / M. Antonakakis, T. April, M. Bailey [et al.]. – Текст : электронный //
    Proceedings of the 26th USENIX Security Symposium. – [S. l.] : USENIX Association, 2017. – P. 1093–1110. –
    ISBN 978-1-931971-40-9.
    *Для работы:* захваченные IoT-устройства в крупных атаках, до 600 тысяч заражений, к актуальности.
    Прочитана аннотация.

## Чего не хватает

- Русскоязычных научных статей мало, нашлась одна (Д. И. Дикий). Стоит спросить руководителя, на
  какие отечественные работы и стандарты кафедра ждёт ссылок.
- Номера томов LNCS у источников 27 и 28 не удалось сверить: страницы Springer требуют входа,
  в поисковой выдаче они указаны как 10656 и 10683.
- Утверждения в пометках «для работы» опираются на названия и аннотации. Перед тем как ссылаться
  на конкретный результат статьи в тексте, её нужно прочитать.
