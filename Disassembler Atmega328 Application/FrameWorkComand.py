import FrameWorkBIN as fbin
import FrameWorkDEC as fdec
import FrameWorkHEX as fhex
import FrameWorkSignedHex as fsignhex
import pandas as pd
import re

condition_programm = {
    'programm_code': '',
    'lss_file_path': 'output/disasm_text.txt',
    'current_comands': [],
    'current_address_flash': '0',
    'reading_position': 0
}

lss_file = open(condition_programm['lss_file_path'], 'r+', encoding='utf-8')

def getHexCodeProgramm(hex_file):
    hex_file = open(hex_file, '+r')
    for line in hex_file.readlines():
        condition_programm['programm_code'] += line[9:-3]

try:
    getHexCodeProgramm('input_files/input.hex')
except:
    print('Ошибка чтения Hex файла')

def interpreterParams(node, d_parameter, r_parameter, k_parameter, p_parameter, k_big_parameter, b_parameter, q_parameter):
    d_parameter = fdec.BIN_TO_DEC(d_parameter)
    r_parameter = fdec.BIN_TO_DEC(r_parameter)
    b_parameter = fdec.BIN_TO_DEC(b_parameter)
    q_parameter = fdec.BIN_TO_DEC(q_parameter)
    if 'sts' not in node['Команда'] and 'lds' not in node['Команда']:
        k_parameter = fdec.DEC_TO_HEX(fdec.BIN_TO_DEC(k_parameter)*2)
    else:
        k_parameter = fdec.DEC_TO_HEX(fdec.BIN_TO_DEC(k_parameter))
    p_parameter = fdec.DEC_TO_HEX(fdec.BIN_TO_DEC(p_parameter))
    k_big_parameter = fdec.DEC_TO_HEX(fdec.BIN_TO_DEC(k_big_parameter))
    if 'movw' in node['Команда']:
        r_parameter *= 2
        d_parameter *= 2
    if 'ldi' in node['Команда'] or 'ser' in node['Команда'] or 'cpi' in node['Команда']:
        d_parameter += 16
    if 'brne' in node['Команда'] or 'brbc' in node['Команда'] or 'brbs' in node['Команда'] or 'breq' in node['Команда'] or 'rjmp' in node['Команда']:
        k_parameter = fsignhex.SIGNED_HEX_TO_DEC(k_parameter)
    else:
        k_parameter = '0x' + k_parameter if k_parameter != '' else '0x0'
    if k_big_parameter == '':
        k_big_parameter = '0'
    if p_parameter == '':
        p_parameter = '0'
    if 'clr' in node['Команда']:
        d_parameter -= 16
    if 'adiw' in node['Команда'] or 'sbiw' in node['Команда']:
        if d_parameter == 0:
            d_parameter = 'r24'
        if d_parameter == 1:
            d_parameter = 'X'
        if d_parameter == 2:
            d_parameter = 'Y'
        if d_parameter == 3:
            d_parameter = 'Z'

    return {'d': d_parameter, 'r': r_parameter, 'k': k_parameter, 'P': p_parameter, 'K': k_big_parameter, 'b': b_parameter, 'q': q_parameter}

def getParams(code_user, mask_comand):
    d_parameter = ''
    r_parameter = ''
    k_parameter = ''
    k_big_parameter = ''
    p_parameter = ''
    b_parameter = ''
    q_parameter = ''
    gived_second_word = False
    for idx in range(0, len(mask_comand), 1):
        if(mask_comand[idx] == 'd'):
            d_parameter += code_user[idx]
        if(mask_comand[idx] == 'r'):
            r_parameter += code_user[idx]
        if(mask_comand[idx] == 'k'):
            if idx > 15:
                if not gived_second_word:
                    condition_programm['current_address_flash'] =  fhex.add(condition_programm['current_address_flash'], '2')
                    code_user = getWordInBIN()
                    gived_second_word = True
                k_parameter += code_user[idx - 16]
            else:
                k_parameter += code_user[idx]
        if(mask_comand[idx] == 'K'):
            k_big_parameter += code_user[idx]
        if(mask_comand[idx] == 'P'):
            p_parameter += code_user[idx]
        if(mask_comand[idx] == 'b'):
            b_parameter += code_user[idx]
        if(mask_comand[idx] == 'q'):
            q_parameter += code_user[idx]
    return [d_parameter, r_parameter, k_parameter, p_parameter, k_big_parameter, b_parameter, q_parameter]

def staticticWord(code_user, node):
    mask_comand = str.replace(node['Код операции'], ' ', '')
    params = getParams(code_user, mask_comand)
    return interpreterParams(node, params[0], params[1], params[2], params[3], params[4], params[5], params[6])    

def putParameters(code_user, node):
    paramets = staticticWord(code_user, node)
    if 'adiw' in node['Команда'] or 'sbiw' in node['Команда']:
        disasm_comand = str.replace(node['Команда'], 'Rdl', paramets['d'])
        disasm_comand = str.replace(disasm_comand, 'K', f' 0x{paramets['K']}')
    else:
        disasm_comand = str.replace(node['Команда'], 'Rd', f'R{paramets['d']}')
        disasm_comand = str.replace(disasm_comand, 'Rr', f'R{paramets['r']}')
        disasm_comand = str.replace(disasm_comand, 'k', f' {paramets['k']}')
        disasm_comand = str.replace(disasm_comand, 'P', f' 0x{paramets['P']}')
        disasm_comand = str.replace(disasm_comand, 'K', f' 0x{paramets['K']}')
        disasm_comand = str.replace(disasm_comand, ',b', f', {paramets['b']}') 
        disasm_comand = str.replace(disasm_comand, '+q', f'+{paramets['q']}') 
    return disasm_comand

def matchMask(code_user, mask_and, mask_xor):
    if len(mask_and) == 32:
        prexor_code = '1'
    else:
        preand_code = fbin.AND(code_user, mask_and)
        prexor_code = fbin.XOR(preand_code, mask_xor)
    return prexor_code

def findComand(code_user):
    initial_dataframe = pd.read_csv('asm_codes.csv', sep=';', encoding='Windows-1251')
    comands = []

    for idx_row in range(0, initial_dataframe.shape[0], 1):
        node = initial_dataframe.iloc[idx_row]
        prexor_code = matchMask(code_user, node['Mask and'], node['Mask xor'])        
        if prexor_code == "0":
            comands.append(node)
        else:
            if len(node['Mask and']) == 32:
                prexor_code = matchMask(code_user, node['Mask and'][0:16], node['Mask xor'][0:16])
                if prexor_code == "0":
                    comands.append(node)

    res_string = f'{condition_programm['current_address_flash']}: '
    condition_programm['current_address_flash'] =  fhex.add(condition_programm['current_address_flash'], '2')
    for i in range(len(comands)):
        res_string += putParameters(code_user, comands[i]) 
        if i != len(comands) - 1:
            res_string += ' / '
    if len(comands) == 0:
        res_string += fbin.BIN_TO_HEX(code_user)
    # else:
    #     res_string += '\t\t\t\t\t\t; hex_code = ' + fbin.BIN_TO_HEX(code_user)
    print(res_string, file=lss_file)

def little_endian_to_direct(word):
    first_byte = word[0:2]
    second_byte = word[2:4]
    return second_byte + first_byte

def getWordInBIN():
    hex_code_comand = little_endian_to_direct(condition_programm['programm_code'][condition_programm['reading_position']:condition_programm['reading_position']+4])
    condition_programm['reading_position'] += 4
    bin_code_comand = fbin.HEX_TO_BIN(hex_code_comand)

    if len(bin_code_comand) < 16:
        bin_code_comand = '0' * (16 - len(bin_code_comand)) + bin_code_comand
    #print(hex_code_comand, bin_code_comand, file=lss_file) #Вывод значений , 
    return bin_code_comand

def replaceNameOfCell(line, registers_mnemonics):
    line = line.strip()
    putted = False
    if 'lds' in line or 'sts' in line or 'out' in line or 'in' in line:
        for idx_row in range(0, registers_mnemonics.shape[0], 1):
            node = registers_mnemonics.iloc[idx_row]
            if node['Адрес'] in line:
                res_string = str.replace(line, node['Адрес'], node['Имя регистра'])
                print(res_string, file=lss_file)
                putted = True
                break
        if not putted:
            print(line, file=lss_file)
    else:
        print(line, file=lss_file)

def clearFile(filename):
    with open(filename, 'wb', buffering=0) as f:
        f.truncate()

def puttingMnemonicOfAdresses():
    registers_mnemonics = pd.read_csv('extended_registers.csv', sep=';', encoding='cp1251')
    lss_file.seek(0)
    lines = lss_file.readlines()
    clearFile(condition_programm['lss_file_path'])
    lss_file.seek(0)
    for line in lines:
        replaceNameOfCell(line, registers_mnemonics)

def putDescriptionISRandPointers(line, nodes_ISR, idx_row):
    line = line.strip()
    if idx_row < 26:
        node = nodes_ISR.iloc[idx_row]
        putted = True
        description = node['Описание']
        print(line+'\t\t\t\t\t ; '+ description, file=lss_file)
    else:
        print(line, file=lss_file)

def puttingISR():
    ISRs = pd.read_csv('names_ISR.csv', sep=';', encoding='cp1251')
    lss_file.seek(0)
    lines = lss_file.readlines()
    clearFile(condition_programm['lss_file_path'])
    lss_file.seek(0)
    idx_row = 0
    for line in lines:
        putDescriptionISRandPointers(line, ISRs, idx_row)
        idx_row += 1

def puttingPointers():
    lss_file.seek(0)
    lines = lss_file.readlines()
    lss_file.seek(0)
    functions = {}
    for line in lines:
        line = line.strip()
        if '*call' in line:
            functions[re.search(r"0x[0-9A-F]+", line).group()] = {'start': re.search(r"0x[0-9A-F]+", line).group(),
                                                                  'end': '-1'}
    
    func_started = False
    for func in functions:
        for line in lines:
            line = line.strip()
            current_addres = re.search(r"[0-9A-F]+:", line).group()[:-1]
            if not func_started and func[2:] == current_addres:
                func_started = True
            if func_started and ('ret' in line or ('rjmp' in line and (int(re.search(r"  [-0-9]+", line).group()) > 30 or int(re.search(r"  [-0-9]+", line).group()) < -30))):
                functions[func]['end'] = current_addres
                func_started = False
    #print(functions)

    clearFile(condition_programm['lss_file_path'])
    lss_file.seek(0)
    func_started = False
    
    for line in lines:
        func_found = False
        line = line.strip()
        current_addres = re.search(r"[0-9A-F]+:", line).group()[:-1]
        for func in functions:
            if func[2:] == current_addres:
                print(line + ' ; FUNCTION STARTED!', file=lss_file)
                func_started = True
                func_found = True
            elif func_started and functions[func]['end'] == current_addres:
                print(line+ ' ; FUNCTION ENDED!', file=lss_file)
                func_found = True
                func_started = False
        if not func_found:
            print(line, file=lss_file)
        
def clearAddress():
    lss_file.seek(0)
    lines = lss_file.readlines()
    clearFile(condition_programm['lss_file_path'])
    lss_file.seek(0)
    for line in lines:
        line = line.strip()
        print(re.search(r":.+", line).group()[2:], file=lss_file)

clearFile(condition_programm['lss_file_path'])

for i in range(26 + 6 + 11 + 4 + 1 + 5 + 1 + 11 + 7 + 12 + 19 + 6 + 60):
    condition_programm['current_comands'] = []
    findComand(getWordInBIN())

puttingMnemonicOfAdresses()
puttingISR()
puttingPointers()
#clearAddress()