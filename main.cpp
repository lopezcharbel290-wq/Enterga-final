/*
Evidencia.2.Actividad Integral Final - Actividad Integral sobre el uso de códigos hash
Lee la citacora ordenada por fecha y hora (resultado de la Actividad Integral 1) y cuenta los
"accesos cercanos" de cada dominio destino: dos conexiones al mimos dominio con 30 segundos o menos de diferencia.
Uso un unordered_map<string, pair<time_T, int>> con el dominio de la llave y el acceso más reciente y el contador como valor.
Al final despliega a los 10 dominios con má accesos cercanos.
Autores: Charbel German Lopez (A01799433), Imad Jared Cabrera Trejo (A01798415)
Fecha: 05-12-2026

*/

#include <algorithm>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using std::cout;
using std::endl;
using std::ifstream;
using std::pair;
using std::string;
using std::stringstream;
using std::unordered_map;
using std::vector;

// Representa un evento de la bitacora con los datos que usa esta actividad
//  ts: fecha y hora del evento
//  ip_d: IP destino como texto
//  domain_d: dominio destino ("-" si la IP no tiene dominio)

struct event {
	std::time_t ts;
	string ip_d;
	string domain_d;
};

/*Se encarga de convertir una linea de la bitacora en un evento
Regresa el evento con su fecha-hora, IP destino y dominio destino
*/
event parseEvent(const string &line) {
	stringstream ss(line);
	string date = "";
	string time = "";
	string ignored = "";
	event e{0, "", ""};

	getline(ss, date, ',');
	getline(ss, time, ',');
	getline(ss, ignored, ',');
	getline(ss, ignored, ',');
	getline(ss, ignored, ',');
	getline(ss, e.ip_d, ',');
	getline(ss, ignored, ',');
	getline(ss, e.domain_d, '\r');

	std::tm dateTime{};
	stringstream ssDate(date + " " + time);
	ssDate >> std::get_time(&dateTime, "%d-%m-%Y %H:%M:%S");
	dateTime.tm_isdst = -1;
	e.ts = std::mktime(&dateTime);
	return e;
}

/*Obtiene la llave con la que se agrupa un evento: su dominio destino o su IP destino
o su IP destino cuando la conexion no tiene dominio ("-")
Regresa dominio destino o, si no tiene IP destino
*/
string getDestinationKey(const event &e) {
	string key = e.domain_d;
	if (key == "-" || key.empty()) {
		key = e.ip_d;
	}
	return key;
}

/*Registra un acceso en el mapa. Si el destino no existe se agrega con el acceso actual y contador 0
Si existe, se suma 1 al contador cuando han pasado 30 segundos o menose desde su accesos
mas reciente y se actualiza el acceso reciente.
accesses: mapa destino -> (acceso mas reciente, accesos cercanos)
key: dominio o IP destino del evento
current: fecha y hora del evento
No regresa valor

*/
void registerAccess(unordered_map<string, pair<std::time_t, int>> &accesses, const string &key, std::time_t current) {
	const double CLOSE_WINDOW_SECONDS = 30.0;
	if (accesses.count(key) == 0) {
		accesses[key] = pair<std::time_t, int>{current, 0};
	} else {
		pair<std::time_t, int> &value = accesses[key];
		if (std::difftime(current, value.first) <= CLOSE_WINDOW_SECONDS) {
			++value.second;
		}
		value.first = current;
	}
}

/*
Lee la bitacora linea por linea y cuenta los accesos cercanos por destino
Regresa true si el archivo pudo abrirse

*/
bool countCloseAccesses(const string &fileName, unordered_map<string, pair<std::time_t, int>> &accesses) {
	ifstream file(fileName);
	bool opened = file.is_open();
	if (!opened) {
		cout << "Error al abrir el archivo" << fileName << endl;
	} else {
		string line = "";
		while (getline(file, line)) {
			if (!line.empty() && line != "\r") {
				event e = parseEvent(line);
				registerAccess(accesses, getDestinationKey(e), e.ts);
			}}
		file.close();
	}
	return opened;
}

/*
Obtiene los destinos con mas accesos de mayor a menor.
Si dos destinos se ordenan alfabeticamente para que el resultado no cambie entre ejecuciones
Regresa el vector de pares (destino, acccesos cercanos)
*/
vector<pair<string, int>> getTopDestinations(const unordered_map<string, pair<std::time_t, int>> &accesses, int topCount) {
	vector<pair<string, int>> counts{};
	for (const auto &entry : accesses) {
		counts.push_back(pair<string, int>{entry.first, entry.second.second});

		std::sort(counts.begin(), counts.end(),
		          [](const pair<string, int> &a, const pair<string, int> &b) {
			          bool isBefore = a.first < b.first;
			          if (a.second != b.second) {
				          isBefore = a.second > b.second;
			          }
			          return isBefore;
		          });

		if (static_cast<int>(counts.size()) > topCount) {
			counts.resize(topCount);
		}
		return counts;
	}

	int main() {
		const string INPUT_FILE = "equipo5_ordenado.csv";
		const int TOP_COUNT = 10;

		unordered_map<string, pair<std::time_t, int>> accesses{};
		int exitCode = 1;

		if (countCloseAccesses(INPUT_FILE, accesses) && !accesses.empty()) {
			cout << "Destinos distintos: " << accesses.size() << endl;
			cout << "\nTop " << TOP_COUNT << " dominios con mas accesos cercanos (<= 30 s):" << endl;

			vector<pair<string, int>> top = getTopDestinations(accesses, TOP_COUNT);
			for (int i = 0; i < static_cast<int>(top.size()); ++i) {
				cout << i + 1 << ". " << top[i].first << ": " << top[i].second << endl;
			}
			exitCode = 0;
		}
		return exitCode;
	}
