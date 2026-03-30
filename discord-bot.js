import { REST, Routes, SlashCommandBuilder, Client, GatewayIntentBits } from "discord.js";

export async function startDiscordBot({ token, clientId, guildId, onGenerateLicense, onDisableLicense, onListLicenses }) {
  const commands = [
    new SlashCommandBuilder()
      .setName("license")
      .setDescription("Zarzadzanie licencjami BetterHud")
      .addSubcommand(subcommand =>
        subcommand
          .setName("generate")
          .setDescription("Generuje nowa licencje BetterHud")
          .addStringOption(option => option.setName("client").setDescription("Nazwa klienta").setRequired(true))
          .addBooleanOption(option => option.setName("buildjar").setDescription("Czy od razu zbudowac jar z osadzonym kluczem?").setRequired(false)))
      .addSubcommand(subcommand =>
        subcommand
          .setName("list")
          .setDescription("Pokazuje ostatnie licencje"))
      .addSubcommand(subcommand =>
        subcommand
          .setName("disable")
          .setDescription("Wygasza konkretna licencje")
          .addStringOption(option => option.setName("license").setDescription("Klucz licencji").setRequired(true))),
    new SlashCommandBuilder()
      .setName("buildjar")
      .setDescription("Buduje jar BetterHud dla istniejacego klucza")
      .addStringOption(option => option.setName("license").setDescription("Klucz licencji").setRequired(true)),
  ].map(command => command.toJSON());

  const rest = new REST({ version: "10" }).setToken(token);
  if (guildId) {
    await rest.put(Routes.applicationGuildCommands(clientId, guildId), { body: commands });
  } else {
    await rest.put(Routes.applicationCommands(clientId), { body: commands });
  }

  const client = new Client({ intents: [GatewayIntentBits.Guilds] });
  client.once("ready", () => {
    console.log(`Discord bot logged in as ${client.user.tag}`);
  });

  client.on("interactionCreate", async interaction => {
    if (!interaction.isChatInputCommand()) {
      return;
    }

    await interaction.deferReply({ ephemeral: true });
    try {
      if (interaction.commandName === "license") {
        const subcommand = interaction.options.getSubcommand(true);
        if (subcommand === "generate") {
          const progressLines = ["Start generowania licencji..."];
          const pushProgress = async line => {
            progressLines.push(line);
            await interaction.editReply({ content: progressLines.join("\n").slice(-1800) });
          };

          const result = await onGenerateLicense({
            mode: "generate",
            clientName: interaction.options.getString("client", true),
            buildJar: interaction.options.getBoolean("buildjar", false) || false,
            issuedBy: `${interaction.user.username} (${interaction.user.id})`,
            onProgress: pushProgress
          });

          const lines = [
            "BUILD SUCCESS",
            `Klient: ${result.license.clientName || "-"}`,
            `Klucz: ${result.license.key}`,
            "Przypiecie: przy pierwszym poprawnym uruchomieniu",
            `Build: ${result.build?.ok ? result.build.jarPath : "pominiety"}`,
            `Artefakt: ${result.build?.sourceJar || "-"}`
          ];
          await interaction.editReply({ content: lines.join("\n") });
          return;
        }

        if (subcommand === "list") {
          if (!onListLicenses) {
            throw new Error("List action is not configured.");
          }

          const result = await onListLicenses();
          const licenses = result.licenses || [];
          if (licenses.length === 0) {
            await interaction.editReply({ content: "Brak licencji w bazie." });
            return;
          }

          const lines = ["OSTATNIE LICENCJE"];
          for (const license of licenses) {
            const status = license.blocked
              ? "BLOCKED"
              : license.expired
                ? "EXPIRED"
                : license.used
                  ? "ACTIVE"
                  : "NEW";
            lines.push(`${license.key} | ${status} | ${license.clientName || "-"} | ${license.firstBoundHwid || license.hwid || "-"}`);
          }
          await interaction.editReply({ content: lines.join("\n").slice(0, 1900) });
          return;
        }

        if (subcommand === "disable") {
          if (!onDisableLicense) {
            throw new Error("Disable action is not configured.");
          }

          const result = await onDisableLicense({
            licenseKey: interaction.options.getString("license", true),
            issuedBy: `${interaction.user.username} (${interaction.user.id})`
          });

          await interaction.editReply({
            content: [
              "LICENCJA WYLACZONA",
              `Klucz: ${result.license.key}`,
              `Komputer: ${result.license.firstBoundHwid || result.license.hwid || "-"}`,
              "Mod dostanie status EXPIRED przy najblizszej weryfikacji i przestanie dzialac."
            ].join("\n")
          });
          return;
        }

        return;
      }

      if (interaction.commandName === "buildjar") {
        const progressLines = ["Start budowania jara..."];
        const pushProgress = async line => {
          progressLines.push(line);
          await interaction.editReply({ content: progressLines.join("\n").slice(-1800) });
        };

        const result = await onGenerateLicense({
          mode: "build",
          licenseKey: interaction.options.getString("license", true),
          issuedBy: `${interaction.user.username} (${interaction.user.id})`,
          onProgress: pushProgress
        });
        await interaction.editReply({
          content: [
            "BUILD SUCCESS",
            `Jar gotowy: ${result.build.jarPath}`,
            `Artefakt: ${result.build.sourceJar || "-"}`,
            "Przypiecie licencji: przy pierwszym poprawnym odpaleniu",
            "Anti-share: proba odpalenia na innym komputerze zablokuje cala licencje."
          ].join("\n")
        });
        return;
      }
    } catch (error) {
      await interaction.editReply({ content: `Blad: ${error.message}` });
    }
  });

  await client.login(token);
}
