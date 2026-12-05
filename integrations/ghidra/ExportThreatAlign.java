// Exporta um recorte de função para o importador JSON local do ThreatAlign.
// @category ThreatAlign

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.Gson;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.InstructionIterator;

public class ExportThreatAlign extends GhidraScript {
    private static final int MAX_INSTRUCTIONS = 2000;
    private static final int MAX_INSTRUCTION_BYTES = 256;

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            throw new IllegalArgumentException("Abra um programa e selecione uma função.");
        }
        var language = currentProgram.getLanguage();
        if (!language.getProcessor().toString().equalsIgnoreCase("x86")
                || language.getLanguageDescription().getSize() != 64
                || language.isBigEndian()) {
            throw new IllegalArgumentException("A exportação requer um programa x86-64.");
        }

        String[] args = getScriptArgs();
        Function function;
        File destination;
        if (isRunningHeadless()) {
            if (args.length != 2) {
                throw new IllegalArgumentException("Informe o símbolo exato e o caminho JSON.");
            }
            function = findUniqueFunction(args[0]);
            destination = new File(args[1]);
        } else {
            function = currentAddress == null ? null : getFunctionContaining(currentAddress);
            destination = null;
        }
        if (function == null) {
            throw new IllegalArgumentException("Selecione uma função delimitada.");
        }

        InstructionIterator it = currentProgram.getListing().getInstructions(function.getBody(), true);
        List<String> instructions = new ArrayList<>();
        while (it.hasNext()) {
            monitor.checkCancelled();
            String instruction = it.next().toString();
            if (instructions.size() >= MAX_INSTRUCTIONS
                    || instruction.getBytes(StandardCharsets.UTF_8).length > MAX_INSTRUCTION_BYTES
                    || instruction.isBlank() || instruction.contains("\n") || instruction.contains("\r")) {
                throw new IOException("O recorte excede as cotas ou contém instrução inválida.");
            }
            instructions.add(instruction);
        }
        if (instructions.isEmpty()) {
            throw new IllegalArgumentException("A função selecionada não contém instruções.");
        }
        if (destination == null) {
            destination = askFile("Exportar recorte JSON do ThreatAlign", "Exportar");
        }
        Files.writeString(
            destination.toPath(),
            new Gson().toJson(instructions) + "\n",
            StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW
        );
        println("Função " + function.getName() + " em " + function.getEntryPoint()
                + ", corpo " + function.getBody() + ", instruções " + instructions.size());
    }

    private Function findUniqueFunction(String name) {
        Function found = null;
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            Function function = functions.next();
            if (function.getName().equals(name)) {
                if (found != null) {
                    throw new IllegalArgumentException("Mais de uma função usa o símbolo informado.");
                }
                found = function;
            }
        }
        return found;
    }
}
