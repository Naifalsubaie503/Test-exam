/* COMMENT: Curated activity-specific TBT content for the Full and Quick briefing tools. */
(() => {
  "use strict";

  window.TBT_CONTENT = {
    focuses: {
      main: { label: "Main activity hazards", hazards: [], controls: [] },
      lineOfFire: {
        label: "Line of Fire",
        hazards: ["People may be struck, crushed or trapped by moving equipment, suspended loads or released energy."],
        controls: ["Identify danger zones before movement starts, establish exclusion zones and keep every person outside the line of fire."]
      },
      communication: {
        label: "Communication & Coordination",
        hazards: ["Conflicting instructions, unclear signals or loss of communication can cause simultaneous actions and unexpected movement."],
        controls: ["Agree one responsible signaler where required, test the agreed communication method and stop the operation immediately if communication is lost or unclear."]
      },
      ppe: {
        label: "PPE & Exposure Prevention",
        hazards: ["Workers may be exposed to impact, dust, noise, fumes, chemicals or other task-specific hazards."],
        controls: ["Select approved PPE from the task risk assessment and SDS where relevant; inspect it before use and never use PPE as a substitute for higher-level controls."]
      },
      housekeeping: {
        label: "Housekeeping & Work Area",
        hazards: ["Poor housekeeping, trailing hoses, scattered materials and blocked access can cause slips, trips and emergency-access problems."],
        controls: ["Keep access and escape routes clear, route hoses and cables safely, segregate waste and remove materials that are not needed for the task."]
      },
      permit: {
        label: "Permit, JSA & Work Authorization",
        hazards: ["Work outside the approved scope or with changed conditions may expose the team to hazards that were not assessed."],
        controls: ["Verify the valid permit, approved JSA, work location, scope, isolations and required approvals; stop and reassess whenever conditions or the work scope change."]
      }
    },

    activities: {
      excavation: {
        label: "Excavation & Earthworks",
        briefing: "Before excavation starts, confirm underground services, ground stability, safe access and the separation of people from moving plant. Conditions must be checked again after weather changes or any change in the excavation.",
        hazards: ["Damage to buried utilities", "Collapse of excavation sides or falling materials", "People struck by excavators or trucks"],
        controls: ["Confirm the approved excavation authorization and locate underground services before digging.", "Use the protection system and safe access required by the ground assessment and approved method.", "Barricade the excavation and keep spoil, materials and equipment clear of edges as required by the approved plan.", "Separate pedestrians from plant, agree communication and use a competent banksman where required.", "Inspect the excavation and surrounding ground before work and whenever conditions change."],
        scenario: "A worker approaches an excavation while an excavator is slewing nearby. Stop the movement, restore the exclusion zone and confirm a safe access route before anyone approaches.",
        dos: ["Check the excavation permit, drawings and service detection records.", "Inspect barriers, access and ground conditions.", "Keep people outside the equipment swing radius and excavation danger area."],
        donts: ["Do not enter an unsupported or unauthorized excavation.", "Do not assume underground services are absent.", "Do not stand beneath the bucket or near the excavator while it is moving."],
        questions: ["How do we confirm underground services before digging?", "What would make us stop and reassess the excavation?", "Where is the safe pedestrian route?"],
        arabicNote: "ركّز مع العمال على الخدمات الأرضية، وانهيار جوانب الحفر، وحركة المعدات. وضّح حدود الحفر ومسار المشاة، ولا تسمح بالدخول قبل التحقق من وسائل الحماية والوصول الآمن."
      },
      lifting: {
        label: "Lifting & Rigging",
        briefing: "A safe lift starts with a suitable lift plan, inspected equipment, competent people and a controlled lifting area. No one should be exposed to a suspended load or enter the lifting danger zone.",
        hazards: ["Dropped or swinging loads", "Failure of unsuitable or damaged lifting accessories", "Crushing or striking within the lifting area"],
        controls: ["Follow the approved lift plan and verify load weight, lifting points, equipment capacity and ground conditions.", "Inspect the crane, rigging accessories and certificates/colour coding as required by site procedure.", "Use competent lifting personnel and agree clear signals or reliable radio communication.", "Barricade the lifting area and keep people clear of suspended loads and the load travel path.", "Stop the lift if visibility, weather, equipment condition or communication becomes unsafe."],
        scenario: "A worker attempts to pass beneath a suspended load to save time. Stop the lift, clear the area and remind the team that nobody may pass or work beneath a suspended load.",
        dos: ["Check the lift plan, equipment and accessories before use.", "Confirm the signaler and communication method.", "Keep the load path and exclusion zone clear."],
        donts: ["Never stand or walk under a suspended load.", "Do not use damaged, uncertified or unsuitable lifting accessories.", "Do not continue when signals are unclear."],
        questions: ["Who is the designated signaler for this lift?", "Where is the exclusion zone?", "What should happen if radio communication fails?"],
        arabicNote: "اشرح أن الرفع يبدأ بالخطة وفحص المعدة والملحقات وتحديد مسؤول الإشارة. أهم نقطة: لا أحد يدخل منطقة الرفع أو يقف تحت حمولة معلّقة، وأي فقدان للاتصال يعني إيقاف العملية."
      },
      loading: {
        label: "Loading & Unloading",
        briefing: "Control vehicle movement, load stability and the people around the truck. Agree how the driver, operator, banksman and ground crew will communicate before loading or unloading begins.",
        hazards: ["Workers caught between a vehicle and nearby objects", "Falling, rolling or shifting materials", "Unexpected vehicle or equipment movement"],
        controls: ["Use a designated loading area with a clear route, stable ground and an exclusion zone.", "Park and secure the vehicle; apply brakes and use wheel chocks where required by the site procedure and risk assessment.", "Check the load is stable and use suitable equipment and approved handling methods.", "Use a competent banksman where required and agree clear signals or radio communication.", "Keep workers out of the line of fire and never between moving equipment and a fixed object."],
        scenario: "A worker stands between a truck and a loader while the loader is approaching the load. Stop the movement and reposition the worker outside the danger zone before work resumes.",
        dos: ["Agree the loading sequence and communication method.", "Keep the driver and ground crew in safe, visible positions.", "Check load stability before releasing restraints or moving the vehicle."],
        donts: ["Do not stand between moving equipment and the truck.", "Do not climb onto an unsecured load.", "Do not move the vehicle until the loading area is clear and the driver receives the agreed signal."],
        questions: ["Where must the ground crew stand during loading?", "Who gives the movement signal?", "What checks are needed before the truck moves?"],
        arabicNote: "وضّح أماكن وقوف السائق والعامل والفلاق مان، ومن المسؤول عن إعطاء الإشارة. امنع الوقوف بين المعدة والشاحنة أو داخل مسار الحركة، وتأكد من ثبات الحمولة قبل التحريك."
      },
      hotwork: {
        label: "Welding & Fabrication",
        briefing: "Before welding, cutting or grinding, confirm the hot-work authorization, control ignition sources and protect nearby workers from sparks, fumes and electrical hazards.",
        hazards: ["Fire or explosion from sparks and combustible materials", "Welding fumes, gases and eye injury", "Electric shock, burns or grinding-wheel failure"],
        controls: ["Verify the hot-work permit, JSA, required gas testing and fire-watch arrangements where applicable.", "Remove or protect combustible materials and provide suitable firefighting equipment.", "Inspect welding machines, cables, holders, gas hoses, regulators and grinding tools before use.", "Provide screens, ventilation and task-specific PPE selected from the risk assessment.", "Maintain fire watch and complete required post-work checks under the project procedure."],
        scenario: "Sparks reach materials outside the immediate work area. Stop hot work, make the area safe, remove or protect combustibles and recheck the fire-watch coverage.",
        dos: ["Check the permit and fire prevention arrangements.", "Inspect tools and cables before connecting them.", "Protect nearby workers and maintain the required fire watch."],
        donts: ["Do not start without the required authorization.", "Do not use damaged cables, discs, hoses or regulators.", "Do not leave hot work unattended when a fire watch is required."],
        questions: ["What must be checked before hot work starts?", "Who is responsible for fire watch?", "What do we do if sparks reach an uncontrolled area?"],
        arabicNote: "نبّه على تصريح العمل الحار، وإزالة المواد القابلة للاشتعال، وفحص المعدات والكابلات، ووجود مراقب الحريق عند الحاجة. لا يبدأ العمل قبل التأكد من التهوية والحماية ومعدات الإطفاء."
      },
      blasting: {
        label: "Sand Blasting & Painting",
        briefing: "Blasting and painting can expose workers to dust, noise, chemicals, compressed air and high-pressure equipment. Control access, inspect equipment and select respiratory and personal protection for the actual exposure.",
        hazards: ["Inhalation of abrasive dust, paint mist or chemical vapours", "High-pressure hose failure, noise and flying particles", "Fire or harmful exposure from coating products"],
        controls: ["Review the JSA, SDS and approved method; establish the restricted work zone and suitable containment/ventilation.", "Select respiratory protection and PPE based on the exposure assessment and approved project requirements.", "Inspect the compressor, hoses, couplings, dead-man controls and spray equipment before use.", "Secure hoses, protect nearby people and never direct compressed air or spray toward a person.", "Control ignition sources and manage coating products and waste according to the SDS and site rules."],
        scenario: "A person without the required protection approaches the blasting zone. Stop the operation, secure the equipment and prevent access until the area is controlled.",
        dos: ["Check SDS, equipment condition and the exclusion zone.", "Wear the respiratory and protective equipment specified for the task.", "Report damaged hoses, leaks or failed controls immediately."],
        donts: ["Do not enter the blasting or painting zone without authorization and required PPE.", "Never point a blasting nozzle or spray gun at a person.", "Do not use unidentified chemicals or transfer them into unlabelled containers."],
        questions: ["What respiratory protection is specified for this task?", "How do we isolate the blasting area?", "What is the action if a hose or dead-man control is defective?"],
        arabicNote: "ركّز على الغبار والأبخرة والضوضاء وضغط الهواء. يجب تحديد معدات التنفس حسب تقييم التعرض وتعليمات المشروع، وفحص الخراطيم ووسائل التحكم، ومنع دخول غير المصرح لهم."
      },
      hydrotest: {
        label: "Hydrotesting",
        briefing: "Hydrotesting involves stored pressure energy. The test pack, calibrated instruments, relief arrangements, exclusion zone and communication must be verified before pressure is introduced.",
        hazards: ["Sudden release of stored pressure energy", "Hose, fitting or temporary connection failure", "Injury from water jet, moving components or unauthorized entry"],
        controls: ["Verify the approved test pack, limits, isolation points and competent test team before testing.", "Confirm pressure gauges, relief devices, hoses, fittings and temporary connections are suitable and within inspection/calibration requirements.", "Establish and barricade the test exclusion zone and keep non-essential people outside.", "Raise pressure in the approved stages while monitoring from a safe position.", "Never tighten, repair or approach a pressurized connection; depressurize, drain as required and verify zero pressure before intervention."],
        scenario: "A small leak is noticed at a pressurized fitting. Do not approach or tighten it. Stop the test in accordance with the procedure, isolate and depressurize before inspection.",
        dos: ["Brief the team on test boundaries, stages and emergency actions.", "Keep the pressure zone controlled and observe from safe positions.", "Verify zero pressure before breaking any connection."],
        donts: ["Do not stand in front of end caps, plugs or temporary fittings.", "Do not tighten or repair a pressurized connection.", "Do not allow unauthorized entry into the test area."],
        questions: ["Where is the exclusion zone during pressurization?", "What do we do if a leak appears?", "How do we verify zero pressure before disconnecting?"],
        arabicNote: "اشرح خطورة الطاقة المخزنة تحت الضغط. لا يقترب العامل من الوصلات أثناء الاختبار ولا يحاول شدّها. عند ظهور تسريب يتم إيقاف الاختبار واتباع الإجراء المعتمد، ولا يتم فك أي وصلة قبل التأكد من تصفير الضغط."
      },
      backfilling: {
        label: "Backfilling",
        briefing: "Backfilling combines moving plant, reversing vehicles, changing ground levels and possible buried services. Keep the work sequence controlled and separate people from equipment at every stage.",
        hazards: ["People struck by reversing trucks or loaders", "Plant operating close to an excavation edge", "Damage to buried services or contact with compactors"],
        controls: ["Confirm the approved backfilling sequence and verify underground services and required inspections before covering them.", "Define plant routes, reversing controls and pedestrian exclusion zones.", "Use a competent banksman where required and agree clear communication before movement.", "Keep equipment away from excavation edges in accordance with the ground assessment and approved plan.", "Use suitable compaction equipment and keep workers clear of moving and vibrating machinery."],
        scenario: "A worker enters the backfilling area to guide a truck without informing the operator. Stop the vehicle, restore the exclusion zone and agree the designated banksman and communication method.",
        dos: ["Confirm the sequence and required inspection before covering services.", "Keep the route and work area clear.", "Maintain separation between pedestrians and moving plant."],
        donts: ["Do not walk behind reversing equipment.", "Do not operate plant close to an edge without verified controls.", "Do not cover services before required checks and approvals are complete."],
        questions: ["Who controls reversing movements?", "What must be inspected before backfilling covers a service?", "Where is the pedestrian exclusion zone?"],
        arabicNote: "وضّح تسلسل الردم، والتأكد من فحص الخدمات قبل تغطيتها، ومسارات المعدات. لا يسمح للعامل بالوقوف خلف الشاحنة أو داخل مسار الرجوع، ويجب الاتفاق على الفلاق مان ووسيلة الاتصال."
      },
      maintenance: {
        label: "Vehicle & Equipment Maintenance",
        briefing: "Maintenance work can expose technicians to unexpected start-up, stored energy, suspended components, pressure and hazardous substances. Isolate the equipment and verify it is safe before anyone works on it.",
        hazards: ["Unexpected start-up or release of stored energy", "Crushing from unsupported raised equipment or components", "Contact with oils, chemicals or hot surfaces"],
        controls: ["Identify all energy sources and apply the approved isolation/lockout process before maintenance.", "Verify zero energy and release stored pressure or other energy using the approved method.", "Support raised equipment and components with suitable rated supports; never rely only on a jack.", "Use suitable tools and PPE, and follow SDS requirements for oils and chemicals.", "Control spills, maintain housekeeping and return guards before handover."],
        scenario: "A technician prepares to work beneath a raised vehicle supported only by a jack. Stop the work and install the approved mechanical supports before anyone enters beneath it.",
        dos: ["Confirm equipment identity, isolation and zero-energy verification.", "Use approved supports, tools and PPE.", "Report defects and clean spills using the site procedure."],
        donts: ["Do not work beneath an unsupported raised load.", "Do not bypass guards or isolation devices.", "Do not restart equipment until the work area is clear and handover is complete."],
        questions: ["How do we verify isolation before maintenance?", "What supports are required before going under raised equipment?", "What must happen before the equipment is restarted?"],
        arabicNote: "ركّز على العزل وفصل مصادر الطاقة والتحقق من عدم وجود طاقة متبقية. يمنع العمل أسفل معدة مرفوعة بالرافعة فقط دون دعامات معتمدة، ويجب عدم إعادة التشغيل قبل اكتمال التسليم."
      },
      general: {
        label: "General Site Safety",
        briefing: "Every worker must understand the task, recognize changing hazards and follow the site controls. Stop and report unsafe conditions before someone is exposed to harm.",
        hazards: ["Slips, trips and falls from poor housekeeping", "Struck-by or caught-between hazards around vehicles and equipment", "Exposure caused by missing or unsuitable PPE"],
        controls: ["Attend the task briefing and understand the JSA, permit and your assigned responsibility.", "Use designated walkways, keep access clear and report damaged barriers or unsafe conditions.", "Wear the PPE required for the work and inspect it before use.", "Stay outside equipment exclusion zones and follow site traffic and communication rules.", "Stop the affected work and inform supervision when conditions or scope change."],
        scenario: "A worker notices that a barricade has been removed while equipment is operating nearby. Stop the affected activity, restore the boundary and inform the responsible supervisor before work resumes.",
        dos: ["Follow signs, barricades and designated routes.", "Keep the work area tidy and report hazards.", "Ask when instructions or signals are unclear."],
        donts: ["Do not bypass safety barriers or warning signs.", "Do not use defective equipment or damaged PPE.", "Do not continue when the work conditions differ from the briefing."],
        questions: ["What is the safe action when a barrier is missing?", "Who should you contact if the task changes?", "What does Stop Work Authority mean in practice?"],
        arabicNote: "ذكّر الفريق بأن السلامة مسؤولية الجميع: الالتزام بمسارات المشاة، ولبس معدات الوقاية المناسبة، والمحافظة على النظافة والحواجز. عند تغير ظروف العمل أو ظهور خطر، يتم إيقاف العمل المتأثر وإبلاغ المشرف."
      }
    }
  };
})();
